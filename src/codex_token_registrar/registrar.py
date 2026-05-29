from __future__ import annotations

import asyncio
import os
import time
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .cleanup import cleanup_session_secret_files
from .codex_process import start_codex_login, terminate_process
from .handoff import CredentialHandoff, FileCredentialHandoff, HttpCallbackHandoff
from .parser import CodexLoginOutputParser, redact_sensitive
from .session import (
    RegistrationSession,
    create_registration_session,
    format_ts,
    prepare_session_dirs,
    utc_now,
    validate_session_id,
    validate_uid,
)
from .signals import SessionSignals, atomic_write_text
from .types import (
    CompletedRegistration,
    HandoffResult,
    PublicRegistrationState,
    RegistrationCancelledError,
    RegistrationFailedError,
    RegistrationStartResult,
    RegistrationStatus,
    SessionNotFoundError,
    StartTimeoutError,
)
from .validation import AuthJsonValidationError, load_and_validate_auth_json


@dataclass(slots=True)
class _FlowFailure(Exception):
    public_state: PublicRegistrationState
    reason: str
    safe_message: str


@dataclass(slots=True)
class _ActiveRegistration:
    session: RegistrationSession
    handoff: CredentialHandoff
    signals: SessionSignals
    ready: asyncio.Future[RegistrationStartResult]
    cancel_event: asyncio.Event
    task: asyncio.Task[None] | None = None
    process: asyncio.subprocess.Process | None = None
    device_code_issued: bool = False


class CodexTokenRegistrar:
    def __init__(
        self,
        *,
        root_dir: str | Path,
        handoff: CredentialHandoff | None = None,
        codex_binary: str = "codex",
        env_overrides: Mapping[str, str] | None = None,
        cancel_other_sessions_for_uid_on_success: bool = True,
    ) -> None:
        self.root_dir = Path(root_dir)
        self.handoff = handoff or FileCredentialHandoff(
            self.root_dir.parent / "codex-auth-inbox"
        )
        self.codex_binary = codex_binary
        self.env_overrides = dict(env_overrides or {})
        self.cancel_other_sessions_for_uid_on_success = (
            cancel_other_sessions_for_uid_on_success
        )
        self._active: dict[str, _ActiveRegistration] = {}
        self._lock = asyncio.Lock()

    async def start(
        self,
        uid: str,
        *,
        timeout_seconds: int | None = None,
        callback_url: str | None = None,
    ) -> RegistrationStartResult:
        session = create_registration_session(
            uid,
            self.root_dir,
            timeout_seconds=timeout_seconds,
            callback_url=callback_url,
        )
        loop = asyncio.get_running_loop()
        handoff = HttpCallbackHandoff(callback_url) if callback_url else self.handoff
        active = _ActiveRegistration(
            session=session,
            handoff=handoff,
            signals=SessionSignals(session.signals_dir),
            ready=loop.create_future(),
            cancel_event=asyncio.Event(),
        )

        async with self._lock:
            self._active[session.session_id] = active

        task = loop.create_task(
            self._run_registration(active),
            name=f"codex-token-registration:{session.session_id}",
        )
        active.task = task

        return await active.ready

    async def get_status(self, session_id: str) -> RegistrationStatus:
        try:
            validate_session_id(session_id)
        except ValueError as exc:
            raise SessionNotFoundError("session not found") from exc

        state_path = self.root_dir / "sessions" / session_id / "signals" / "state.json"
        if not state_path.exists():
            raise SessionNotFoundError("session not found")

        payload = SessionSignals(state_path.parent).read_state()
        return RegistrationStatus(
            session_id=payload["session_id"],
            uid=payload["uid"],
            state=payload["state"],
            message=payload["message"],
            created_at=payload["created_at"],
            updated_at=payload["updated_at"],
            expires_at=payload.get("expires_at"),
        )

    async def cancel(self, session_id: str, uid: str) -> None:
        validate_uid(uid)
        try:
            validate_session_id(session_id)
        except ValueError as exc:
            raise SessionNotFoundError("session not found") from exc

        async with self._lock:
            active = self._active.get(session_id)

        if active is None:
            status = await self.get_status(session_id)
            if status.uid != uid:
                raise SessionNotFoundError("session not found")
            return

        if active.session.uid != uid:
            raise SessionNotFoundError("session not found")

        active.cancel_event.set()
        if active.process is not None:
            await terminate_process(active.process)
        if active.task is not None:
            try:
                await asyncio.wait_for(asyncio.shield(active.task), timeout=5.0)
            except asyncio.TimeoutError:
                return

    async def _run_registration(self, active: _ActiveRegistration) -> None:
        session = active.session
        signals = active.signals
        parser = CodexLoginOutputParser()
        stdout_tail: deque[str] = deque(maxlen=50)
        stderr_tail: deque[str] = deque(maxlen=50)
        stdout_task: asyncio.Task[None] | None = None
        stderr_task: asyncio.Task[None] | None = None

        try:
            prepare_session_dirs(session)
            atomic_write_text(
                session.config_path,
                'cli_auth_credentials_store = "file"\n',
                0o600,
            )

            signals.append_event(session, "session.created", include_uid=True)
            signals.append_event(session, "codex_home.ready")
            signals.write_state(
                session,
                "created",
                "Preparing isolated Codex device-code login.",
            )

            process = await start_codex_login(
                session,
                codex_binary=self.codex_binary,
                env_overrides=self.env_overrides,
            )
            active.process = process
            signals.append_event(session, "login.started")

            if process.stdout is None or process.stderr is None:
                raise _FlowFailure(
                    "error",
                    "codex_pipe_unavailable",
                    "Codex login could not be monitored.",
                )

            stdout_task = asyncio.create_task(
                self._read_stdout(active, parser, stdout_tail)
            )
            stderr_task = asyncio.create_task(self._read_stderr(active, stderr_tail))

            outcome = await self._wait_for_process_or_stop(active, process)
            await self._finish_reader_tasks(stdout_task, stderr_task)

            if outcome == "timeout":
                raise _FlowFailure(
                    "timeout",
                    "device_code_timeout",
                    "The device code expired before approval.",
                )
            if outcome == "cancelled":
                raise _FlowFailure(
                    "cancelled",
                    "cancelled",
                    "The device-code registration was cancelled.",
                )
            if process.returncode != 0:
                reason = (
                    "codex_exited_before_device_code"
                    if not active.device_code_issued
                    else "codex_exited_nonzero"
                )
                message = (
                    "Codex exited before issuing a device code."
                    if not active.device_code_issued
                    else "Codex exited before completing device-code login."
                )
                raise _FlowFailure("error", reason, message)
            if not active.device_code_issued:
                raise _FlowFailure(
                    "error",
                    "codex_exited_before_device_code",
                    "Codex exited before issuing a device code.",
                )
            if not session.auth_json_path.exists():
                raise _FlowFailure(
                    "error",
                    "auth_json_missing",
                    "Codex reported successful login, but no file-backed auth.json was found.",
                )

            signals.append_event(session, "auth_json.detected")
            auth_json, summary = load_and_validate_auth_json(session.auth_json_path)
            signals.append_event(
                session,
                "auth_json.validated",
                auth_mode=summary.auth_mode,
                has_access_token=summary.has_access_token,
                has_id_token=summary.has_id_token,
                has_refresh_token=summary.has_refresh_token,
                has_account_id=summary.account_id is not None,
                warnings=list(summary.warnings),
            )

            captured_at = format_ts(utc_now())
            signals.append_event(session, "handoff.started", method=active.handoff.method)
            handoff_result = await active.handoff.handoff(session, auth_json, captured_at)
            signals.append_event(
                session,
                "handoff.complete",
                method=handoff_result.method,
            )

            await self._complete_registration(
                active,
                summary_account_id=summary.account_id,
                summary_last_refresh=summary.last_refresh,
                captured_at=captured_at,
                handoff_result=handoff_result,
            )
        except AuthJsonValidationError as exc:
            await self._fail_registration(
                active,
                "error",
                exc.reason,
                exc.safe_message,
                stdout_tail,
                stderr_tail,
            )
        except _FlowFailure as exc:
            await self._fail_registration(
                active,
                exc.public_state,
                exc.reason,
                exc.safe_message,
                stdout_tail,
                stderr_tail,
            )
        except Exception as exc:
            await self._fail_registration(
                active,
                "error",
                "internal_error",
                f"Registrar failed while running Codex login: {type(exc).__name__}.",
                stdout_tail,
                stderr_tail,
            )
        finally:
            if stdout_task:
                stdout_task.cancel()
            if stderr_task:
                stderr_task.cancel()
            async with self._lock:
                self._active.pop(session.session_id, None)

    async def _read_stdout(
        self,
        active: _ActiveRegistration,
        parser: CodexLoginOutputParser,
        stdout_tail: deque[str],
    ) -> None:
        process = active.process
        if process is None or process.stdout is None:
            return

        while True:
            line = await process.stdout.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace")
            redacted = redact_sensitive(text).strip()
            if redacted:
                stdout_tail.append(redacted)

            device_code = parser.feed_line(text)
            if device_code and not active.device_code_issued:
                active.device_code_issued = True
                active.signals.append_event(active.session, "device_code.issued")
                active.signals.write_state(
                    active.session,
                    "waiting_for_approval",
                    "Waiting for user approval through OpenAI device-code flow.",
                    verification_url=device_code.verification_url,
                    one_time_code=device_code.one_time_code,
                )
                if not active.ready.done():
                    active.ready.set_result(
                        RegistrationStartResult(
                            session_id=active.session.session_id,
                            uid=active.session.uid,
                            verification_url=device_code.verification_url,
                            one_time_code=device_code.one_time_code,
                            expires_at=format_ts(active.session.expires_at),
                        )
                    )

    async def _read_stderr(
        self,
        active: _ActiveRegistration,
        stderr_tail: deque[str],
    ) -> None:
        process = active.process
        if process is None or process.stderr is None:
            return

        log_path = active.session.logs_dir / "codex-login.stderr.redacted.log"
        fd = os.open(log_path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            while True:
                line = await process.stderr.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace")
                redacted = redact_sensitive(text)
                stripped = redacted.strip()
                if stripped:
                    stderr_tail.append(stripped)
                os.write(fd, redacted.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    async def _wait_for_process_or_stop(
        self,
        active: _ActiveRegistration,
        process: asyncio.subprocess.Process,
    ) -> str:
        deadline = time.monotonic() + active.session.timeout_seconds
        wait_task = asyncio.create_task(process.wait())
        cancel_task = asyncio.create_task(active.cancel_event.wait())
        try:
            remaining = max(0.0, deadline - time.monotonic())
            done, _pending = await asyncio.wait(
                {wait_task, cancel_task},
                timeout=remaining,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                await terminate_process(process)
                return "timeout"
            if cancel_task in done and active.cancel_event.is_set():
                await terminate_process(process)
                return "cancelled"
            return "exited"
        finally:
            for task in (wait_task, cancel_task):
                if not task.done():
                    task.cancel()

    async def _finish_reader_tasks(self, *tasks: asyncio.Task[None] | None) -> None:
        existing = [task for task in tasks if task is not None]
        if not existing:
            return
        try:
            await asyncio.wait_for(
                asyncio.gather(*existing, return_exceptions=True),
                timeout=2.0,
            )
        except asyncio.TimeoutError:
            for task in existing:
                task.cancel()

    async def _complete_registration(
        self,
        active: _ActiveRegistration,
        *,
        summary_account_id: str | None,
        summary_last_refresh: str | None,
        captured_at: str,
        handoff_result: HandoffResult,
    ) -> None:
        session = active.session
        signals = active.signals

        try:
            cleanup_session_secret_files(session)
            signals.append_event(session, "cleanup.complete")
        except Exception as exc:
            await self._fail_registration(
                active,
                "error",
                "cleanup_failed",
                f"Registrar handed off the credential but failed to clean up temporary files: {type(exc).__name__}.",
                deque(maxlen=0),
                deque(maxlen=0),
            )
            return

        completed = CompletedRegistration(
            session_id=session.session_id,
            uid=session.uid,
            auth_mode="chatgpt",
            account_id=summary_account_id,
            last_refresh=summary_last_refresh,
            captured_at=captured_at,
            handoff_method=handoff_result.method,  # type: ignore[arg-type]
        )
        signals.write_complete(completed, receipt=handoff_result.receipt)
        signals.write_state(session, "complete", "Codex connected successfully.")

        if self.cancel_other_sessions_for_uid_on_success:
            await self._cancel_other_active_sessions_for_uid(session.uid, session.session_id)

    async def _cancel_other_active_sessions_for_uid(
        self,
        uid: str,
        completed_session_id: str,
    ) -> None:
        async with self._lock:
            others = [
                active
                for session_id, active in self._active.items()
                if session_id != completed_session_id and active.session.uid == uid
            ]

        for active in others:
            active.cancel_event.set()
            if active.process is not None:
                await terminate_process(active.process)

    async def _fail_registration(
        self,
        active: _ActiveRegistration,
        state: PublicRegistrationState,
        reason: str,
        safe_message: str,
        stdout_tail: deque[str],
        stderr_tail: deque[str],
    ) -> None:
        session = active.session
        signals = active.signals

        try:
            if active.process is not None:
                await terminate_process(active.process)
        except ProcessLookupError:
            pass

        cleanup_reason = None
        try:
            cleanup_session_secret_files(session)
        except Exception as exc:
            cleanup_reason = f"cleanup_failed:{type(exc).__name__}"

        if cleanup_reason:
            reason = cleanup_reason
            state = "error"
            safe_message = "Registrar failed to clean up temporary credential files."

        event_name = {
            "timeout": "registration.timeout",
            "cancelled": "registration.cancelled",
            "error": "registration.error",
            "created": "registration.error",
            "waiting_for_approval": "registration.error",
            "complete": "registration.error",
        }[state]
        try:
            signals.append_event(session, event_name, reason=reason)
            if state == "error":
                signals.write_error(
                    session,
                    reason,
                    safe_message,
                    stdout_tail=list(stdout_tail),
                    stderr_tail=list(stderr_tail),
                )
            signals.write_state(session, state, safe_message, reason=reason)
        finally:
            if not active.ready.done():
                if state == "timeout":
                    active.ready.set_exception(StartTimeoutError(reason, safe_message))
                elif state == "cancelled":
                    active.ready.set_exception(
                        RegistrationCancelledError(reason, safe_message)
                    )
                else:
                    active.ready.set_exception(RegistrationFailedError(reason, safe_message))
