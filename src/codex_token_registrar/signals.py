from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .session import RegistrationSession, format_ts, utc_now
from .types import CompletedRegistration, PublicRegistrationState


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        fsync_dir(path.parent)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        finally:
            raise


def atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), mode)


def atomic_write_json(path: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    atomic_write_text(path, data, mode)


def append_ndjson(path: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, mode)
    try:
        os.write(fd, line.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)


class SessionSignals:
    def __init__(self, signals_dir: Path) -> None:
        self.signals_dir = signals_dir

    @property
    def state_path(self) -> Path:
        return self.signals_dir / "state.json"

    @property
    def events_path(self) -> Path:
        return self.signals_dir / "events.ndjson"

    @property
    def complete_path(self) -> Path:
        return self.signals_dir / "complete.json"

    @property
    def error_path(self) -> Path:
        return self.signals_dir / "error.json"

    def append_event(
        self,
        session: RegistrationSession,
        event: str,
        **fields: Any,
    ) -> None:
        payload: dict[str, Any] = {
            "ts": format_ts(utc_now()),
            "event": event,
            "session_id": session.session_id,
        }
        if fields.pop("include_uid", False):
            payload["uid"] = session.uid
        payload.update(fields)
        append_ndjson(self.events_path, payload)

    def write_state(
        self,
        session: RegistrationSession,
        state: PublicRegistrationState,
        message: str,
        *,
        verification_url: str | None = None,
        one_time_code: str | None = None,
        reason: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "session_id": session.session_id,
            "uid": session.uid,
            "state": state,
            "message": message,
            "created_at": format_ts(session.created_at),
            "updated_at": format_ts(utc_now()),
            "expires_at": format_ts(session.expires_at),
        }
        if verification_url:
            payload["verification_url"] = verification_url
        if one_time_code:
            payload["one_time_code"] = one_time_code
        if reason:
            payload["reason"] = reason
        if extra:
            payload.update(extra)
        atomic_write_json(self.state_path, payload)

    def write_complete(
        self,
        completed: CompletedRegistration,
        receipt: dict[str, Any] | None = None,
    ) -> None:
        payload = completed.to_dict()
        if receipt:
            payload["receipt"] = receipt
        atomic_write_json(self.complete_path, payload)

    def write_error(
        self,
        session: RegistrationSession,
        reason: str,
        safe_message: str,
        *,
        stdout_tail: list[str] | None = None,
        stderr_tail: list[str] | None = None,
    ) -> None:
        payload: dict[str, Any] = {
            "session_id": session.session_id,
            "uid": session.uid,
            "state": "error",
            "reason": reason,
            "safe_message": safe_message,
            "created_at": format_ts(session.created_at),
            "updated_at": format_ts(utc_now()),
        }
        if stdout_tail:
            payload["stdout_tail_redacted"] = stdout_tail
        if stderr_tail:
            payload["stderr_tail_redacted"] = stderr_tail
        atomic_write_json(self.error_path, payload)

    def read_state(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))
