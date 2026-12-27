import tempfile
import unittest
from pathlib import Path

from hacking_tools.log_analyzer import analyze_log


class LogAnalyzerTests(unittest.TestCase):
    def test_summarizes_failed_logins_and_http_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "server.log"
            path.write_text(
                "Failed password for root from 192.0.2.10\n"
                "Failed password for root from 192.0.2.10\n"
                '127.0.0.1 - - "GET /missing HTTP/1.1" 404 12\n'
                '127.0.0.1 - - "POST / HTTP/1.1" 500 12\n',
                encoding="utf-8",
            )

            report = analyze_log(path)

        self.assertEqual(report["line_count"], 4)
        self.assertEqual(report["failed_authentication_lines"], 2)
        self.assertEqual(report["http_4xx_lines"], 1)
        self.assertEqual(report["http_5xx_lines"], 1)
        self.assertEqual(report["repeated_failed_authentication_ips"], {"192.0.2.10": 2})

    def test_failed_minimum_must_be_positive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.log"
            path.write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                analyze_log(path, failed_minimum=0)


if __name__ == "__main__":
    unittest.main()
