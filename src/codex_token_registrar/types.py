from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal


PublicRegistrationState = Literal[
    "created",
    "waiting_for_approval",
    "complete",
    "timeout",
    "cancelled",
    "error",
]

HandoffMethod = Literal["file", "callback"]


class RegistrarError(Exception):
    """Base exception for registrar failures."""


class UIDValidationError(RegistrarError, ValueError):
    """Raised when a caller supplies an invalid uid."""


class SessionNotFoundError(RegistrarError, LookupError):
    """Raised when a session id does not exist."""


class RegistrationFailedError(RegistrarError):
    """Raised when registration fails before a device code can be returned."""

    def __init__(self, reason: str, safe_message: str) -> None:
        super().__init__(safe_message)
        self.reason = reason
        self.safe_message = safe_message


class StartTimeoutError(RegistrationFailedError):
    """Raised when startup times out before a device code is issued."""


class RegistrationCancelledError(RegistrationFailedError):
    """Raised when registration is cancelled before a device code is issued."""


@dataclass(frozen=True, slots=True)
class StartRegistrationInput:
    uid: str
    timeout_seconds: int | None = None
    callback_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RegistrationStartResult:
    session_id: str
    uid: str
    verification_url: str
    one_time_code: str
    expires_at: str
    status: Literal["waiting_for_approval"] = "waiting_for_approval"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class RegistrationStatus:
    session_id: str
    uid: str
    state: PublicRegistrationState
    message: str
    created_at: str
    updated_at: str
    expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class CompletedRegistration:
    session_id: str
    uid: str
    auth_mode: Literal["chatgpt"]
    captured_at: str
    handoff_method: HandoffMethod
    account_id: str | None = None
    last_refresh: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AuthJsonSummary:
    auth_mode: Literal["chatgpt"]
    has_access_token: bool
    has_id_token: bool
    has_refresh_token: bool
    account_id: str | None = None
    last_refresh: str | None = None
    warnings: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class HandoffResult:
    method: HandoffMethod
    receipt: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
