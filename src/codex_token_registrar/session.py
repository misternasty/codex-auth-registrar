from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .types import UIDValidationError

DEFAULT_TIMEOUT_SECONDS = 900
MAX_TIMEOUT_SECONDS = 900
UID_PATTERN = re.compile(r"^[a-zA-Z0-9_:@.-]{1,128}$")
SESSION_ID_PATTERN = re.compile(r"^reg_[a-f0-9]{32}$")


def utc_now() -> datetime:
    return datetime.now(UTC)


def format_ts(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def validate_uid(uid: str) -> str:
    if not UID_PATTERN.fullmatch(uid):
        raise UIDValidationError(
            "uid must match ^[a-zA-Z0-9_:@.-]{1,128}$ and must not be used as a path"
        )
    return uid


def validate_session_id(session_id: str) -> str:
    if not SESSION_ID_PATTERN.fullmatch(session_id):
        raise ValueError("invalid session_id")
    return session_id


def clamp_timeout(timeout_seconds: int | None) -> int:
    if timeout_seconds is None:
        return DEFAULT_TIMEOUT_SECONDS
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    return min(timeout_seconds, MAX_TIMEOUT_SECONDS)


@dataclass(frozen=True, slots=True)
class RegistrationSession:
    session_id: str
    uid: str
    root_dir: Path
    created_at: datetime
    expires_at: datetime
    timeout_seconds: int
    callback_url: str | None = None

    @property
    def sessions_dir(self) -> Path:
        return self.root_dir / "sessions"

    @property
    def session_dir(self) -> Path:
        return self.sessions_dir / self.session_id

    @property
    def codex_home(self) -> Path:
        return self.session_dir / "codex-home"

    @property
    def sandbox_home(self) -> Path:
        return self.session_dir / "home"

    @property
    def signals_dir(self) -> Path:
        return self.session_dir / "signals"

    @property
    def logs_dir(self) -> Path:
        return self.session_dir / "logs"

    @property
    def config_path(self) -> Path:
        return self.codex_home / "config.toml"

    @property
    def auth_json_path(self) -> Path:
        return self.codex_home / "auth.json"


def new_session_id() -> str:
    return f"reg_{uuid.uuid4().hex}"


def create_registration_session(
    uid: str,
    root_dir: str | Path,
    timeout_seconds: int | None = None,
    callback_url: str | None = None,
) -> RegistrationSession:
    valid_uid = validate_uid(uid)
    timeout = clamp_timeout(timeout_seconds)
    created_at = utc_now()
    return RegistrationSession(
        session_id=new_session_id(),
        uid=valid_uid,
        root_dir=Path(root_dir),
        created_at=created_at,
        expires_at=created_at + timedelta(seconds=timeout),
        timeout_seconds=timeout,
        callback_url=callback_url,
    )


def secure_mkdir(path: Path, mode: int = 0o700) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, mode)


def prepare_session_dirs(session: RegistrationSession) -> None:
    secure_mkdir(session.root_dir, 0o700)
    secure_mkdir(session.sessions_dir, 0o700)
    secure_mkdir(session.session_dir, 0o700)
    secure_mkdir(session.codex_home, 0o700)
    secure_mkdir(session.sandbox_home, 0o700)
    secure_mkdir(session.signals_dir, 0o700)
    secure_mkdir(session.logs_dir, 0o700)
