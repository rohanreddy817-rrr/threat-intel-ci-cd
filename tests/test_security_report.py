"""Unit tests for security_report consolidated reporting and gate logic."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

import security_report


class TestSecurityReport(unittest.TestCase):
    def _write_json(self, path: Path, payload: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")

    def test_all_clean_returns_safe_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            threat_path = base / "threat.json"
            secret_path = base / "secret.json"
            trivy_path = base / "trivy.json"

            self._write_json(
                threat_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 2,
                    "ioc_entries_loaded": 1,
                    "indicators_checked": 1,
                    "indicators_queued": 1,
                    "otx_configured": True,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(
                secret_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 3,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(
                trivy_path,
                {
                    "Results": [
                        {
                            "Target": "requirements.txt",
                            "Packages": [
                                {"Name": "example", "Version": "1.0.0"}
                            ],
                            "Vulnerabilities": [
                                {
                                    "VulnerabilityID": "CVE-2025-0001",
                                    "PkgName": "example",
                                    "InstalledVersion": "1.0.0",
                                    "Severity": "LOW",
                                }
                            ],
                        }
                    ]
                },
            )

            report, markdown, code = security_report.generate_security_report(
                threat_intel_path=threat_path,
                secret_scan_path=secret_path,
                trivy_path=trivy_path,
                output_json=base / "out.json",
                output_md=base / "out.md",
                threat_exit_code=0,
                secret_exit_code=0,
                trivy_exit_code=0,
            )

            self.assertEqual(code, security_report.EXIT_SAFE)
            self.assertEqual(report["overall_status"], security_report.STATUS_SAFE)
            self.assertIn("SAFE", markdown)
            self.assertEqual(report["scanners"]["trivy"]["targets_scanned"], 1)
            self.assertEqual(report["scanners"]["trivy"]["packages_scanned"], 1)
            self.assertEqual(report["summary"]["total_findings"], 0)

    def test_confirmed_threats_return_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            threat_path = base / "threat.json"
            secret_path = base / "secret.json"
            trivy_path = base / "trivy.json"

            self._write_json(
                threat_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 2,
                    "ioc_entries_loaded": 1,
                    "indicators_checked": 1,
                    "indicators_queued": 1,
                    "otx_configured": True,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(
                secret_path,
                {
                    "status": "THREATS DETECTED",
                    "incomplete": False,
                    "files_scanned": 3,
                    "findings": [
                        {
                            "category": "HARDCODED_PASSWORD",
                            "severity": "HIGH",
                            "file": "demo_leak.py",
                            "line": 3,
                            "message": "Hardcoded password detected",
                        }
                    ],
                    "errors": [],
                },
            )
            self._write_json(
                trivy_path,
                {
                    "Results": [
                        {
                            "Target": "requirements.txt",
                            "Vulnerabilities": [
                                {
                                    "VulnerabilityID": "CVE-2026-9999",
                                    "PkgName": "requests",
                                    "InstalledVersion": "2.19.0",
                                    "FixedVersion": "2.32.3",
                                    "Severity": "CRITICAL",
                                }
                            ],
                        }
                    ]
                },
            )

            report, markdown, code = security_report.generate_security_report(
                threat_intel_path=threat_path,
                secret_scan_path=secret_path,
                trivy_path=trivy_path,
                threat_exit_code=0,
                secret_exit_code=1,
                trivy_exit_code=42,
            )

            self.assertEqual(code, security_report.EXIT_THREATS_DETECTED)
            self.assertEqual(report["overall_status"], security_report.STATUS_THREATS_DETECTED)
            self.assertEqual(report["summary"]["total_findings"], 2)
            self.assertIn("THREATS DETECTED", markdown)
            self.assertIn("CVE-2026-9999", markdown)

    def test_incomplete_or_missing_scan_never_returns_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            threat_path = base / "threat.json"
            secret_path = base / "secret.json"
            missing_trivy = base / "trivy_missing.json"

            self._write_json(
                threat_path,
                {
                    "status": "SCAN INCOMPLETE / ERROR",
                    "incomplete": True,
                    "files_scanned": 2,
                    "ioc_entries_loaded": 1,
                    "indicators_checked": 0,
                    "indicators_queued": 1,
                    "otx_configured": False,
                    "findings": [],
                    "errors": [{"message": "OTX_API_KEY not set"}],
                },
            )
            self._write_json(
                secret_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 3,
                    "findings": [],
                    "errors": [],
                },
            )

            report, markdown, code = security_report.generate_security_report(
                threat_intel_path=threat_path,
                secret_scan_path=secret_path,
                trivy_path=missing_trivy,
                threat_exit_code=2,
                secret_exit_code=0,
                trivy_exit_code=127,
            )

            self.assertEqual(code, security_report.EXIT_INCOMPLETE)
            self.assertEqual(report["overall_status"], security_report.STATUS_INCOMPLETE)
            self.assertIn("SCAN INCOMPLETE / ERROR", markdown)
            self.assertGreaterEqual(report["summary"]["total_errors"], 2)

    def test_trivy_execution_failure_with_empty_json_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            threat_path = base / "threat.json"
            secret_path = base / "secret.json"
            trivy_path = base / "trivy.json"

            self._write_json(
                threat_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 1,
                    "ioc_entries_loaded": 0,
                    "indicators_checked": 0,
                    "indicators_queued": 0,
                    "otx_configured": True,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(
                secret_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 1,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(trivy_path, {"Results": []})

            report, _, code = security_report.generate_security_report(
                threat_intel_path=threat_path,
                secret_scan_path=secret_path,
                trivy_path=trivy_path,
                threat_exit_code=0,
                secret_exit_code=0,
                trivy_exit_code=1,  # unexpected execution failure, NOT 42
            )

            self.assertEqual(code, security_report.EXIT_INCOMPLETE)
            self.assertEqual(report["overall_status"], security_report.STATUS_INCOMPLETE)

    def test_trivy_zero_targets_with_exit_0_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            threat_path = base / "threat.json"
            secret_path = base / "secret.json"
            trivy_path = base / "trivy.json"

            self._write_json(
                threat_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 1,
                    "ioc_entries_loaded": 0,
                    "indicators_checked": 0,
                    "indicators_queued": 0,
                    "otx_configured": True,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(
                secret_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 1,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(trivy_path, {"Results": []})

            report, markdown, code = security_report.generate_security_report(
                threat_intel_path=threat_path,
                secret_scan_path=secret_path,
                trivy_path=trivy_path,
                threat_exit_code=0,
                secret_exit_code=0,
                trivy_exit_code=0,
            )

            self.assertEqual(code, security_report.EXIT_INCOMPLETE)
            self.assertEqual(report["overall_status"], security_report.STATUS_INCOMPLETE)
            self.assertIn("zero scanned targets", markdown)

    def test_trivy_zero_packages_with_exit_0_is_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            threat_path = base / "threat.json"
            secret_path = base / "secret.json"
            trivy_path = base / "trivy.json"

            self._write_json(
                threat_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 1,
                    "ioc_entries_loaded": 0,
                    "indicators_checked": 0,
                    "indicators_queued": 0,
                    "otx_configured": True,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(
                secret_path,
                {
                    "status": "SAFE",
                    "incomplete": False,
                    "files_scanned": 1,
                    "findings": [],
                    "errors": [],
                },
            )
            self._write_json(
                trivy_path,
                {
                    "Results": [
                        {
                            "Target": "requirements.txt",
                            "Packages": [],
                        }
                    ]
                },
            )

            report, markdown, code = security_report.generate_security_report(
                threat_intel_path=threat_path,
                secret_scan_path=secret_path,
                trivy_path=trivy_path,
                threat_exit_code=0,
                secret_exit_code=0,
                trivy_exit_code=0,
            )

            self.assertEqual(code, security_report.EXIT_INCOMPLETE)
            self.assertEqual(report["overall_status"], security_report.STATUS_INCOMPLETE)
            self.assertEqual(report["scanners"]["trivy"]["targets_scanned"], 1)
            self.assertEqual(report["scanners"]["trivy"]["packages_scanned"], 0)
            self.assertIn("zero discovered packages", markdown)


if __name__ == "__main__":
    unittest.main()
