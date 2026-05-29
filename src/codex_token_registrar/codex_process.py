from __future__ import annotations

import asyncio
import os
from collections.abc import Mapping

from .session import RegistrationSession

DEFAULT_PATH = "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
BLOCKED_ENV_KEYS = {
    "CODEX_AUTH_JSON",
    "CODEX_HOME",
    "OPENAI_API_KEY",
}


def build_codex_environment(
    session: RegistrationSession,
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env: dict[str, str] = {
        "CODEX_HOME": str(session.codex_home),
        "HOME": str(session.sandbox_home),
        "PATH": os.environ.get("PATH", DEFAULT_PATH),
        "TERM": os.environ.get("TERM", "dumb"),
    }

    for key in ("LANG", "LC_ALL", "CODEX_CA_CERTIFICATE"):
        if os.environ.get(key):
            env[key] = os.environ[key]

    if overrides:
        for key, value in overrides.items():
            if key in BLOCKED_ENV_KEYS:
                continue
            env[key] = value

    return env


async def start_codex_login(
    session: RegistrationSession,
    *,
    codex_binary: str = "codex",
    env_overrides: Mapping[str, str] | None = None,
) -> asyncio.subprocess.Process:
    env = build_codex_environment(session, env_overrides)
    return await asyncio.create_subprocess_exec(
        codex_binary,
        "login",
        "--device-auth",
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )


async def terminate_process(
    process: asyncio.subprocess.Process,
    *,
    grace_seconds: float = 3.0,
) -> None:
    if process.returncode is not None:
        return

    process.terminate()
    try:
        await asyncio.wait_for(process.wait(), timeout=grace_seconds)
    except asyncio.TimeoutError:
        if process.returncode is None:
            process.kill()
            await process.wait()
