import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codex_token_registrar.validation import AuthJsonValidationError, validate_auth_json


VALID_AUTH = {
    "auth_mode": "chatgpt",
    "tokens": {
        "id_token": "id",
        "access_token": "access",
        "refresh_token": "refresh",
        "account_id": "acct_123",
    },
    "last_refresh": "2026-05-05T18:25:42Z",
}


class ValidationTests(unittest.TestCase):
    def test_valid_chatgpt_auth_json_returns_redacted_summary(self) -> None:
        summary = validate_auth_json(VALID_AUTH)

        self.assertEqual(summary.auth_mode, "chatgpt")
        self.assertTrue(summary.has_access_token)
        self.assertTrue(summary.has_refresh_token)
        self.assertEqual(summary.account_id, "acct_123")
        self.assertEqual(summary.last_refresh, "2026-05-05T18:25:42Z")

    def test_invalid_auth_mode_is_rejected(self) -> None:
        payload = dict(VALID_AUTH)
        payload["auth_mode"] = "api_key"

        with self.assertRaises(AuthJsonValidationError) as raised:
            validate_auth_json(payload)

        self.assertEqual(raised.exception.reason, "invalid_auth_mode")

    def test_missing_refresh_token_is_rejected(self) -> None:
        payload = {
            "auth_mode": "chatgpt",
            "tokens": {"id_token": "id", "access_token": "access"},
        }

        with self.assertRaises(AuthJsonValidationError):
            validate_auth_json(payload)


if __name__ == "__main__":
    unittest.main()
