import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codex_token_registrar import CodexTokenRegistrar, FileCredentialHandoff


def write_fake_codex(path: Path, body: str) -> None:
    path.write_text(
        "#!/usr/bin/env python3\n" + textwrap.dedent(body),
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class RegistrarTests(unittest.IsolatedAsyncioTestCase):
    async def test_successful_registration_hands_off_and_cleans_codex_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_codex = tmp_path / "codex"
            write_fake_codex(
                fake_codex,
                r"""
                import json
                import os
                import sys
                import time

                assert sys.argv[1:] == ["login", "--device-auth"]
                assert os.environ["CODEX_HOME"]
                assert "OPENAI_API_KEY" not in os.environ

                print("https://auth.openai.com/codex/device", flush=True)
                print("DLVD-ZMW43", flush=True)
                auth_path = os.path.join(os.environ["CODEX_HOME"], "auth.json")
                with open(auth_path, "w", encoding="utf-8") as handle:
                    json.dump(
                        {
                            "auth_mode": "chatgpt",
                            "tokens": {
                                "id_token": "id",
                                "access_token": "access",
                                "refresh_token": "refresh",
                                "account_id": "acct_123",
                            },
                            "last_refresh": "2026-05-05T18:25:42Z",
                        },
                        handle,
                    )
                os.chmod(auth_path, 0o600)
                print("Successfully logged in", flush=True)
                """,
            )

            root = tmp_path / "registrar"
            inbox = tmp_path / "inbox"
            registrar = CodexTokenRegistrar(
                root_dir=root,
                handoff=FileCredentialHandoff(inbox),
                codex_binary=str(fake_codex),
                env_overrides={"OPENAI_API_KEY": "must_not_be_inherited"},
            )

            start = await registrar.start("user_123", timeout_seconds=5)
            self.assertEqual(start.verification_url, "https://auth.openai.com/codex/device")
            self.assertEqual(start.one_time_code, "DLVD-ZMW43")

            for _ in range(50):
                status = await registrar.get_status(start.session_id)
                if status.state == "complete":
                    break
                await self.asyncio_sleep(0.05)

            self.assertEqual(status.state, "complete")
            self.assertFalse((root / "sessions" / start.session_id / "codex-home").exists())
            self.assertTrue((inbox / f"{start.session_id}.auth.json").exists())

            handed_off = json.loads(
                (inbox / f"{start.session_id}.auth.json").read_text(encoding="utf-8")
            )
            self.assertEqual(handed_off["tokens"]["refresh_token"], "refresh")

    async def test_codex_exit_before_device_code_raises_start_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_codex = tmp_path / "codex"
            write_fake_codex(
                fake_codex,
                r"""
                import sys
                print("no code for you", file=sys.stderr, flush=True)
                raise SystemExit(2)
                """,
            )
            registrar = CodexTokenRegistrar(
                root_dir=tmp_path / "registrar",
                handoff=FileCredentialHandoff(tmp_path / "inbox"),
                codex_binary=str(fake_codex),
            )

            with self.assertRaises(Exception) as raised:
                await registrar.start("user_123", timeout_seconds=5)

            self.assertIn("Codex exited before issuing a device code", str(raised.exception))

    async def asyncio_sleep(self, delay: float) -> None:
        import asyncio

        await asyncio.sleep(delay)


if __name__ == "__main__":
    unittest.main()
