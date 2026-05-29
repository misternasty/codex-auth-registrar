"""Codex ChatGPT device-code token registrar."""

from .handoff import (
    CallbackThenFileHandoff,
    CredentialHandoff,
    FileCredentialHandoff,
    HttpCallbackHandoff,
)
from .registrar import CodexTokenRegistrar
from .types import (
    AuthJsonSummary,
    CompletedRegistration,
    HandoffResult,
    RegistrationCancelledError,
    RegistrationFailedError,
    RegistrationStartResult,
    RegistrationStatus,
    RegistrarError,
    SessionNotFoundError,
    StartRegistrationInput,
    StartTimeoutError,
    UIDValidationError,
)

__all__ = [
    "AuthJsonSummary",
    "CallbackThenFileHandoff",
    "CodexTokenRegistrar",
    "CompletedRegistration",
    "CredentialHandoff",
    "FileCredentialHandoff",
    "HandoffResult",
    "HttpCallbackHandoff",
    "RegistrationCancelledError",
    "RegistrationFailedError",
    "RegistrationStartResult",
    "RegistrationStatus",
    "RegistrarError",
    "SessionNotFoundError",
    "StartRegistrationInput",
    "StartTimeoutError",
    "UIDValidationError",
]
