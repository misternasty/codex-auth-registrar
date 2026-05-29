import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codex_token_registrar.parser import CodexLoginOutputParser, redact_sensitive


class ParserTests(unittest.TestCase):
    def test_device_code_is_issued_when_url_and_code_are_seen(self) -> None:
        parser = CodexLoginOutputParser()

        self.assertIsNone(parser.feed_line("Open this URL:\n"))
        self.assertIsNone(parser.feed_line("https://auth.openai.com/codex/device\n"))
        issued = parser.feed_line("DLVD-ZMW43\n")

        self.assertIsNotNone(issued)
        self.assertEqual(issued.verification_url, "https://auth.openai.com/codex/device")
        self.assertEqual(issued.one_time_code, "DLVD-ZMW43")

    def test_success_line_is_tracked(self) -> None:
        parser = CodexLoginOutputParser()
        parser.feed_line("Successfully logged in\n")
        self.assertTrue(parser.success_seen)

    def test_redaction_hides_device_codes_and_tokens(self) -> None:
        redacted = redact_sensitive(
            'Authorization: Bearer abc.def.ghi code DLVD-ZMW43 "access_token":"secret"'
        )
        self.assertIn("[redacted]", redacted)
        self.assertIn("[device-code-redacted]", redacted)
        self.assertNotIn("secret", redacted)
        self.assertNotIn("DLVD-ZMW43", redacted)


if __name__ == "__main__":
    unittest.main()
