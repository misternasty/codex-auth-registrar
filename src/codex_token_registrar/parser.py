from __future__ import annotations

import re
from dataclasses import dataclass

DEVICE_URL_RE = re.compile(r"https://auth\.openai\.com/codex/device\b")
CODE_RE = re.compile(r"\b[A-Z0-9]{4,8}(?:-[A-Z0-9]{4,8}){1,3}\b")
SUCCESS_RE = re.compile(r"Successfully logged in", re.IGNORECASE)
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

SECRET_PATTERNS = [
    re.compile(
        r'("(?:access_token|refresh_token|id_token)"\s*:\s*")[^"]+(")',
        re.IGNORECASE,
    ),
    re.compile(r"\bAuthorization:\s*Bearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE),
    re.compile(r"\bOPENAI_API_KEY=[^\s]+", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
]


def strip_ansi(value: str) -> str:
    return ANSI_RE.sub("", value)


def redact_sensitive(value: str) -> str:
    redacted = value
    for pattern in SECRET_PATTERNS:
        if "access_token|refresh_token|id_token" in pattern.pattern:
            redacted = pattern.sub(r"\1[redacted]\2", redacted)
        else:
            redacted = pattern.sub("[redacted]", redacted)
    redacted = CODE_RE.sub("[device-code-redacted]", redacted)
    return redacted


@dataclass(frozen=True, slots=True)
class DeviceCode:
    verification_url: str
    one_time_code: str


class CodexLoginOutputParser:
    """Line-oriented parser for `codex login --device-auth` output."""

    def __init__(self) -> None:
        self.verification_url: str | None = None
        self.one_time_code: str | None = None
        self.success_seen = False
        self._issued = False
        self._url_seen = False

    @property
    def issued(self) -> bool:
        return self._issued

    def feed_line(self, line: str) -> DeviceCode | None:
        clean = strip_ansi(line).strip()

        if SUCCESS_RE.search(clean):
            self.success_seen = True

        if self.verification_url is None:
            url_match = DEVICE_URL_RE.search(clean)
            if url_match:
                self.verification_url = url_match.group(0)
                self._url_seen = True

        if self.one_time_code is None and self._url_seen:
            code_match = CODE_RE.search(clean)
            if code_match:
                self.one_time_code = code_match.group(0)

        if (
            not self._issued
            and self.verification_url is not None
            and self.one_time_code is not None
        ):
            self._issued = True
            return DeviceCode(
                verification_url=self.verification_url,
                one_time_code=self.one_time_code,
            )

        return None
