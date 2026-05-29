import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codex_token_registrar.handoff import FileCredentialHandoff
from codex_token_registrar.session import create_registration_session


class FileHandoffTests(unittest.IsolatedAsyncioTestCase):
    async def test_file_handoff_writes_auth_and_metadata_with_private_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "registrar"
            inbox = Path(tmp) / "inbox"
            session = create_registration_session("user_123", root)
            handoff = FileCredentialHandoff(inbox)

            result = await handoff.handoff(
                session,
                {
                    "auth_mode": "chatgpt",
                    "tokens": {
                        "id_token": "id",
                        "access_token": "access",
                        "refresh_token": "refresh",
                    },
                },
                "2026-05-05T18:25:42Z",
            )

            self.assertEqual(result.method, "file")
            auth_path = inbox / f"{session.session_id}.auth.json"
            meta_path = inbox / f"{session.session_id}.meta.json"
            self.assertTrue(auth_path.exists())
            self.assertTrue(meta_path.exists())
            self.assertEqual(os.stat(inbox).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(auth_path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(meta_path).st_mode & 0o777, 0o600)

            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertEqual(meta["uid"], "user_123")
            self.assertEqual(meta["source"], "codex-device-registrar")


if __name__ == "__main__":
    unittest.main()
