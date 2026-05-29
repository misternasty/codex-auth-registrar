from __future__ import annotations

import os
import shutil
from pathlib import Path

from .session import RegistrationSession


def _make_writable(path: str) -> None:
    try:
        os.chmod(path, 0o700)
    except FileNotFoundError:
        pass


def remove_tree(path: Path) -> None:
    if not path.exists():
        return

    def onerror(function, value, _exc_info):  # type: ignore[no-untyped-def]
        _make_writable(value)
        function(value)

    shutil.rmtree(path, onerror=onerror)


def cleanup_session_secret_files(session: RegistrationSession) -> None:
    """Delete temporary credential-bearing homes while keeping redacted signals."""

    remove_tree(session.codex_home)
    remove_tree(session.sandbox_home)
