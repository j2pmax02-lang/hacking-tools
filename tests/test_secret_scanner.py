import tempfile
import unittest
from pathlib import Path

from hacking_tools.secret_scanner import scan_path


class SecretScannerTests(unittest.TestCase):
    def test_detects_private_key_and_token_assignment(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example.env"
            path.write_text(
                "api_key = abcdefghijklmnop\n"
                "-----BEGIN PRIVATE KEY-----\n",
                encoding="utf-8",
            )

            findings = scan_path(Path(directory))

        kinds = {finding["type"] for finding in findings}
        self.assertIn("generic_token", kinds)
        self.assertIn("private_key", kinds)

    def test_skips_hidden_and_venv_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hidden = root / ".hidden"
            hidden.mkdir()
            (hidden / "key.txt").write_text("api_key = abcdefghijklmnop", encoding="utf-8")
            venv = root / ".venv"
            venv.mkdir()
            (venv / "key.txt").write_text("api_key = abcdefghijklmnop", encoding="utf-8")

            findings = scan_path(root)

        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
