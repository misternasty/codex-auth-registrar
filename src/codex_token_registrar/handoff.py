from __future__ import annotations

import asyncio
import hashlib
import hmac
import http.client
import json
import os
import socket
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from .session import RegistrationSession, secure_mkdir
from .signals import atomic_write_json
from .types import HandoffResult


class CredentialHandoff(Protocol):
    @property
    def method(self) -> str:
        ...

    async def handoff(
        self,
        session: RegistrationSession,
        auth_json: dict[str, Any],
        captured_at: str,
    ) -> HandoffResult:
        ...


class FileCredentialHandoff:
    def __init__(self, inbox_dir: str | Path) -> None:
        self.inbox_dir = Path(inbox_dir)

    @property
    def method(self) -> str:
        return "file"

    async def handoff(
        self,
        session: RegistrationSession,
        auth_json: dict[str, Any],
        captured_at: str,
    ) -> HandoffResult:
        secure_mkdir(self.inbox_dir, 0o700)
        auth_path = self.inbox_dir / f"{session.session_id}.auth.json"
        meta_path = self.inbox_dir / f"{session.session_id}.meta.json"
        meta = {
            "session_id": session.session_id,
            "uid": session.uid,
            "captured_at": captured_at,
            "source": "codex-device-registrar",
            "auth_mode": "chatgpt",
        }

        atomic_write_json(auth_path, auth_json, 0o600)
        atomic_write_json(meta_path, meta, 0o600)
        return HandoffResult(
            method="file",
            receipt={
                "auth_path": str(auth_path),
                "meta_path": str(meta_path),
            },
        )


class _UnixSocketHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_socket_path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self.unix_socket_path = unix_socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_socket_path)
        self.sock = sock


class HttpCallbackHandoff:
    def __init__(
        self,
        url: str,
        *,
        timeout_seconds: float = 10.0,
        signing_secret: bytes | None = None,
        max_body_bytes: int = 1_000_000,
        max_response_bytes: int = 1_000_000,
    ) -> None:
        self.url = url
        self.timeout_seconds = timeout_seconds
        self.signing_secret = signing_secret
        self.max_body_bytes = max_body_bytes
        self.max_response_bytes = max_response_bytes

    @property
    def method(self) -> str:
        return "callback"

    async def handoff(
        self,
        session: RegistrationSession,
        auth_json: dict[str, Any],
        captured_at: str,
    ) -> HandoffResult:
        body = json.dumps(
            {
                "uid": session.uid,
                "session_id": session.session_id,
                "auth_json": auth_json,
                "captured_at": captured_at,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        if len(body) > self.max_body_bytes:
            raise ValueError("credential handoff body exceeds max_body_bytes")

        headers = {
            "Content-Type": "application/json",
            "Idempotency-Key": session.session_id,
        }
        if self.signing_secret:
            digest = hmac.new(self.signing_secret, body, hashlib.sha256).hexdigest()
            headers["X-Codex-Registrar-Signature"] = f"sha256={digest}"

        receipt = await asyncio.to_thread(
            self._post_json,
            self.url,
            body,
            headers,
        )
        return HandoffResult(method="callback", receipt=receipt)

    def _post_json(
        self,
        url: str,
        body: bytes,
        headers: dict[str, str],
    ) -> dict[str, Any]:
        if url.startswith("http://unix:"):
            return self._post_unix_socket(url, body, headers)

        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                response_body = response.read(self.max_response_bytes + 1)
                status = response.status
        except urllib.error.HTTPError as exc:
            response_body = exc.read(self.max_response_bytes + 1)
            raise RuntimeError(f"callback handoff failed with HTTP {exc.code}") from exc

        if len(response_body) > self.max_response_bytes:
            raise RuntimeError("callback response exceeded max_response_bytes")
        if status < 200 or status >= 300:
            raise RuntimeError(f"callback handoff failed with HTTP {status}")
        return _decode_receipt(response_body)

    def _post_unix_socket(
        self,
        url: str,
        body: bytes,
        headers: dict[str, str],
    ) -> dict[str, Any]:
        socket_path, request_path = _parse_unix_url(url)
        conn = _UnixSocketHTTPConnection(socket_path, self.timeout_seconds)
        try:
            conn.request("POST", request_path, body=body, headers=headers)
            response = conn.getresponse()
            response_body = response.read(self.max_response_bytes + 1)
            status = response.status
        finally:
            conn.close()

        if len(response_body) > self.max_response_bytes:
            raise RuntimeError("callback response exceeded max_response_bytes")
        if status < 200 or status >= 300:
            raise RuntimeError(f"callback handoff failed with HTTP {status}")
        return _decode_receipt(response_body)


class CallbackThenFileHandoff:
    def __init__(
        self,
        callback: HttpCallbackHandoff,
        fallback: FileCredentialHandoff,
    ) -> None:
        self.callback = callback
        self.fallback = fallback

    @property
    def method(self) -> str:
        return "callback"

    async def handoff(
        self,
        session: RegistrationSession,
        auth_json: dict[str, Any],
        captured_at: str,
    ) -> HandoffResult:
        try:
            return await self.callback.handoff(session, auth_json, captured_at)
        except Exception:
            return await self.fallback.handoff(session, auth_json, captured_at)


def _parse_unix_url(url: str) -> tuple[str, str]:
    rest = url.removeprefix("http://unix:")
    separator = rest.find(":/")
    if separator <= 0:
        raise ValueError(
            "unix callback URL must look like http://unix:/path/socket.sock:/request/path"
        )
    socket_path = rest[:separator]
    request_path = rest[separator + 1 :]
    if not socket_path.startswith(os.sep) or not request_path.startswith("/"):
        raise ValueError(
            "unix callback URL must include an absolute socket path and request path"
        )
    return socket_path, request_path


def _decode_receipt(response_body: bytes) -> dict[str, Any]:
    if not response_body:
        return {}
    try:
        parsed = json.loads(response_body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError("callback response was not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError("callback response must be a JSON object")
    return parsed
