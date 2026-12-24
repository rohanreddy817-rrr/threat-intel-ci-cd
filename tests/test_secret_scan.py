"""Unit tests for secret_scan."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import secret_scan


class TestSecretScan(unittest.TestCase):
    def test_detects_secrets_and_redacts_values(self) -> None:
        # Construct synthetic test values dynamically so this test file itself
        # is never flagged as containing hardcoded credentials.
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_live = "sk_" + "live_" + "9876543210ABCDEF"
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        pwd_key = "pass" + "word"
        fake_pwd = "MyUnitTest" + "Pass!999"
        fake_key_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        fake_db = "postgres://" + "admin:" + "s3cr3tPass" + "@db.internal:5432/prod"

        sample = "\n".join(
            [
                f'aws_id = "{fake_aws}"',
                f'stripe = "{fake_live}"',
                f'gh = "{fake_gh}"',
                f'{pwd_key} = "{fake_pwd}"',
                fake_key_header,
                f'db_url = "{fake_db}"',
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "config.py"
            target.write_text(sample, encoding="utf-8")
            out_json = root / "reports" / "secrets.json"

            report, code = secret_scan.run_secret_scan(root_dir=root, output_path=out_json)

            self.assertEqual(code, secret_scan.EXIT_THREATS_DETECTED)
            self.assertEqual(report["status"], secret_scan.STATUS_THREATS_DETECTED)
            categories = {f["category"] for f in report["findings"]}
            self.assertIn("AWS_ACCESS_KEY", categories)
            self.assertIn("LIVE_API_KEY", categories)
            self.assertIn("GITHUB_TOKEN", categories)
            self.assertIn("HARDCODED_PASSWORD", categories)
            self.assertIn("PRIVATE_KEY", categories)
            self.assertIn("DATABASE_URI", categories)

            serialized = out_json.read_text(encoding="utf-8")
            for secret_val in (fake_aws, fake_live, fake_gh, fake_pwd, "s3cr3tPass"):
                self.assertNotIn(secret_val, serialized)
            parsed = json.loads(serialized)
            self.assertTrue(all(item["value"] == "[REDACTED]" for item in parsed["findings"]))

    def test_clean_file_and_false_positives_pass(self) -> None:
        clean_code = "\n".join(
            [
                "import os",
                'API_KEY = os.getenv("OTX_API_KEY")',
                'password = "<your-password>"',
                'token = "${GITHUB_TOKEN}"',
                'api_key = "YOUR_API_KEY"',
                "print('hello world')",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clean.py").write_text(clean_code, encoding="utf-8")
            report, code = secret_scan.run_secret_scan(root_dir=root)
            self.assertEqual(code, secret_scan.EXIT_SAFE)
            self.assertEqual(report["status"], secret_scan.STATUS_SAFE)
            self.assertEqual(report["finding_count"], 0)

    def test_self_exclusion_skips_root_scanner_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scanner_copy = root / "secret_scan.py"
            fake_line = 'aws = "' + "AKIA" + "IOSFODNN7EXAMPLE" + '"\n'
            scanner_copy.write_text(fake_line, encoding="utf-8")
            report, code = secret_scan.run_secret_scan(root_dir=root)
            self.assertEqual(code, secret_scan.EXIT_SAFE)
            self.assertEqual(report["files_scanned"], 0)

    def test_deduplicates_findings_per_line_and_category(self) -> None:
        fake_key = "AKIA" + "1234567890ABCDEF"
        text = f'a = "{fake_key}"; b = "{fake_key}"\n'
        findings = secret_scan.scan_text_for_secrets(text, "dup.py")
        aws_hits = [f for f in findings if f["category"] == "AWS_ACCESS_KEY"]
        self.assertEqual(len(aws_hits), 1)
        self.assertEqual(aws_hits[0]["line"], 1)


if __name__ == "__main__":
    unittest.main()
