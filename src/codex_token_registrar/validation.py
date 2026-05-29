from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .types import AuthJsonSummary, RegistrationFailedError


class AuthJsonValidationError(RegistrationFailedError):
    """Raised when Codex produced an auth.json that cannot be handed off."""


def _non_empty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def validate_auth_json(payload: Any) -> AuthJsonSummary:
    if not isinstance(payload, dict):
        raise AuthJsonValidationError(
            "auth_json_invalid",
            "Codex login completed, but auth.json was not a JSON object.",
        )

    auth_mode = payload.get("auth_mode")
    if auth_mode != "chatgpt":
        raise AuthJsonValidationError(
            "invalid_auth_mode",
            "Codex login completed, but the resulting credential was not ChatGPT-managed Codex auth.",
        )

    tokens = payload.get("tokens")
    if not isinstance(tokens, dict):
        raise AuthJsonValidationError(
            "auth_json_invalid",
            "Codex login completed, but auth.json did not contain a tokens object.",
        )

    missing = [
        key
        for key in ("access_token", "id_token", "refresh_token")
        if not _non_empty_string(tokens.get(key))
    ]
    if missing:
        raise AuthJsonValidationError(
            "auth_json_invalid",
            "Codex login completed, but auth.json was missing required token fields.",
        )

    warnings: list[str] = []
    last_refresh = payload.get("last_refresh")
    if last_refresh is not None and not isinstance(last_refresh, str):
        warnings.append("last_refresh was present but was not a string")
        last_refresh = None
    elif last_refresh is None:
        warnings.append("last_refresh was absent")

    account_id = tokens.get("account_id")
    if account_id is not None and not isinstance(account_id, str):
        warnings.append("tokens.account_id was present but was not a string")
        account_id = None

    return AuthJsonSummary(
        auth_mode="chatgpt",
        has_access_token=True,
        has_id_token=True,
        has_refresh_token=True,
        account_id=account_id,
        last_refresh=last_refresh,
        warnings=tuple(warnings),
    )


def load_auth_json(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except FileNotFoundError as exc:
        raise AuthJsonValidationError(
            "auth_json_missing",
            "Codex reported successful login, but no file-backed auth.json was found.",
        ) from exc
    except json.JSONDecodeError as exc:
        raise AuthJsonValidationError(
            "auth_json_invalid",
            "Codex login completed, but auth.json was not valid JSON.",
        ) from exc

    if not isinstance(payload, dict):
        raise AuthJsonValidationError(
            "auth_json_invalid",
            "Codex login completed, but auth.json was not a JSON object.",
        )
    return payload


def load_and_validate_auth_json(path: Path) -> tuple[dict[str, Any], AuthJsonSummary]:
    payload = load_auth_json(path)
    summary = validate_auth_json(payload)
    return payload, summary
