"""Unit tests for threat_intel.threat_check."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import requests

from threat_intel import threat_check


class TestIndicatorValidation(unittest.TestCase):
    def test_valid_and_invalid_ipv4(self) -> None:
        self.assertTrue(threat_check.is_valid_ipv4("1.1.1.1"))
        self.assertTrue(threat_check.is_valid_ipv4("192.168.1.1"))
        self.assertTrue(threat_check.is_global_ipv4("1.1.1.1"))
        self.assertFalse(threat_check.is_global_ipv4("127.0.0.1"))
        self.assertFalse(threat_check.is_global_ipv4("192.168.1.1"))
        self.assertFalse(threat_check.is_global_ipv4("203.0.113.10"))  # RFC 5737 doc range
        self.assertFalse(threat_check.is_valid_ipv4("999.999.999.999"))
        self.assertFalse(threat_check.is_valid_ipv4("1.2.3"))
        self.assertFalse(threat_check.is_valid_ipv4("a.b.c.d"))

    def test_valid_and_invalid_domains(self) -> None:
        self.assertTrue(threat_check.is_valid_domain("malicious-example.com"))
        self.assertTrue(threat_check.is_valid_domain("sub.domain-test.net"))
        self.assertFalse(threat_check.is_valid_domain("notadomain"))
        self.assertFalse(threat_check.is_valid_domain("-bad.com"))
        self.assertFalse(threat_check.is_valid_domain("bad-.com"))
        self.assertFalse(threat_check.is_valid_domain("1.2.3.4"))
        self.assertFalse(threat_check.is_valid_domain("os.path.join", restrict_tlds=True))

    def test_valid_and_invalid_hashes(self) -> None:
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertTrue(threat_check.is_valid_hash(md5))
        self.assertTrue(threat_check.is_valid_hash(sha1))
        self.assertTrue(threat_check.is_valid_hash(sha256))
        self.assertEqual(threat_check.hash_algorithm(md5), "MD5")
        self.assertEqual(threat_check.hash_algorithm(sha1), "SHA-1")
        self.assertEqual(threat_check.hash_algorithm(sha256), "SHA-256")
        self.assertFalse(threat_check.is_valid_hash("12345"))
        self.assertFalse(threat_check.is_valid_hash("z" * 32))

    def test_classify_indicator_and_endpoints(self) -> None:
        self.assertEqual(threat_check.classify_indicator(" 1.1.1.1 "), ("IPv4", "1.1.1.1"))
        self.assertEqual(
            threat_check.classify_indicator("BAD-DOMAIN.COM"),
            ("domain", "bad-domain.com"),
        )
        sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        self.assertEqual(threat_check.classify_indicator(sha256), ("hash", sha256.lower()))
        self.assertEqual(threat_check.classify_indicator("invalid!!"), (None, "invalid!!"))

        self.assertTrue(
            threat_check.build_otx_endpoint("IPv4", "1.1.1.1").endswith("/IPv4/1.1.1.1/general")
        )
        self.assertTrue(
            threat_check.build_otx_endpoint("domain", "bad-domain.com").endswith(
                "/domain/bad-domain.com/general"
            )
        )
        self.assertTrue(
            threat_check.build_otx_endpoint("hash", sha256.lower()).endswith(
                f"/file/{sha256.lower()}/general"
            )
        )


MOCK_OTX_TOKEN = "unit-test-" + "otx-placeholder"


class TestOTXClient(unittest.TestCase):
    def _mock_response(self, status_code: int, payload: object = None) -> MagicMock:
        resp = MagicMock()
        resp.status_code = status_code
        resp.json.return_value = payload
        return resp

    def test_missing_api_key_returns_error(self) -> None:
        result = threat_check.check_indicator_otx("1.1.1.1", api_key="")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"], "missing_api_key")

    def test_non_global_ip_is_skipped(self) -> None:
        result = threat_check.check_indicator_otx("192.168.1.5", api_key=MOCK_OTX_TOKEN)
        self.assertEqual(result["status"], "skipped")

    @patch("threat_intel.threat_check.requests.get")
    def test_otx_positive_response(self, mock_get: MagicMock) -> None:
        mock_get.return_value = self._mock_response(
            200,
            {
                "pulse_info": {
                    "count": 3,
                    "pulses": [{"name": "Test Botnet Campaign"}],
                },
                "country_name": "Testland",
            },
        )
        result = threat_check.check_indicator_otx("1.1.1.1", api_key=MOCK_OTX_TOKEN)
        self.assertEqual(result["status"], "malicious")
        self.assertEqual(result["pulse_count"], 3)
        self.assertEqual(result["pulses"], ["Test Botnet Campaign"])
        mock_get.assert_called_once()
        _, kwargs = mock_get.call_args
        self.assertEqual(kwargs["headers"]["X-OTX-API-KEY"], MOCK_OTX_TOKEN)

    @patch("threat_intel.threat_check.requests.get")
    def test_otx_clean_response(self, mock_get: MagicMock) -> None:
        mock_get.return_value = self._mock_response(200, {"pulse_info": {"count": 0, "pulses": []}})
        result = threat_check.check_indicator_otx("bad-domain.com", api_key=MOCK_OTX_TOKEN)
        self.assertEqual(result["status"], "clean")
        self.assertEqual(result["pulse_count"], 0)

    @patch("threat_intel.threat_check.requests.get")
    def test_otx_404_treated_as_clean_unindexed(self, mock_get: MagicMock) -> None:
        mock_get.return_value = self._mock_response(404)
        md5 = "d41d8cd98f00b204e9800998ecf8427e"
        result = threat_check.check_indicator_otx(md5, api_key=MOCK_OTX_TOKEN)
        self.assertEqual(result["status"], "clean")

    @patch("threat_intel.threat_check.requests.get")
    def test_otx_timeout(self, mock_get: MagicMock) -> None:
        mock_get.side_effect = requests.exceptions.Timeout("timed out")
        result = threat_check.check_indicator_otx("1.1.1.1", api_key=MOCK_OTX_TOKEN, timeout=3)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"], "timeout")

    @patch("threat_intel.threat_check.requests.get")
    def test_otx_connection_error(self, mock_get: MagicMock) -> None:
        mock_get.side_effect = requests.exceptions.ConnectionError("unreachable")
        result = threat_check.check_indicator_otx("1.1.1.1", api_key=MOCK_OTX_TOKEN)
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error"], "connection_error")

    @patch("threat_intel.threat_check.requests.get")
    def test_otx_rate_limit_and_auth_errors(self, mock_get: MagicMock) -> None:
        mock_get.return_value = self._mock_response(429)
        rate_res = threat_check.check_indicator_otx("1.1.1.1", api_key=MOCK_OTX_TOKEN)
        self.assertEqual(rate_res["status"], "error")
        self.assertEqual(rate_res["error"], "rate_limited")

        mock_get.return_value = self._mock_response(403)
        auth_res = threat_check.check_indicator_otx("1.1.1.1", api_key=MOCK_OTX_TOKEN)
        self.assertEqual(auth_res["status"], "error")
        self.assertEqual(auth_res["error"], "auth_error")
        self.assertNotIn(MOCK_OTX_TOKEN, auth_res["details"])

    @patch("threat_intel.threat_check.requests.get")
    def test_otx_invalid_json_and_500(self, mock_get: MagicMock) -> None:
        mock_get.return_value = self._mock_response(500)
        srv_res = threat_check.check_indicator_otx("1.1.1.1", api_key=MOCK_OTX_TOKEN)
        self.assertEqual(srv_res["status"], "error")
        self.assertEqual(srv_res["error"], "http_500")

        bad_json = MagicMock()
        bad_json.status_code = 200
        bad_json.json.side_effect = ValueError("not json")
        mock_get.return_value = bad_json
        json_res = threat_check.check_indicator_otx("1.1.1.1", api_key=MOCK_OTX_TOKEN)
        self.assertEqual(json_res["status"], "error")
        self.assertEqual(json_res["error"], "invalid_json")


class TestThreatScanWorkflow(unittest.TestCase):
    @patch("threat_intel.threat_check.requests.get")
    def test_clean_repo_returns_safe(self, mock_get: MagicMock) -> None:
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"pulse_info": {"count": 0, "pulses": []}}
        mock_get.return_value = resp

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('hello world')\n", encoding="utf-8")
            ioc_file = root / "malicious_iocs.txt"
            ioc_file.write_text("# safe test list\n1.1.1.1\n1.1.1.1\n", encoding="utf-8")
            out_json = root / "reports" / "threat.json"

            report, code = threat_check.run_threat_scan(
                root_dir=root,
                ioc_file=ioc_file,
                output_path=out_json,
                api_key=MOCK_OTX_TOKEN,
            )
            self.assertEqual(code, threat_check.EXIT_SAFE)
            self.assertEqual(report["status"], threat_check.STATUS_SAFE)
            self.assertEqual(report["ioc_entries_loaded"], 1)  # deduplicated
            self.assertEqual(mock_get.call_count, 1)  # no duplicate requests
            loaded = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertNotIn(MOCK_OTX_TOKEN, json.dumps(loaded))

    @patch("threat_intel.threat_check.requests.get")
    def test_local_ioc_match_blocks_with_line_number(self, mock_get: MagicMock) -> None:
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"pulse_info": {"count": 0, "pulses": []}}
        mock_get.return_value = resp

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "app"
            app_dir.mkdir()
            (app_dir / "config.py").write_text(
                "ok = True\nbad = '203.0.113.42'\nother = 'safe-domain.example'\n",
                encoding="utf-8",
            )
            ioc_file = root / "malicious_iocs.txt"
            ioc_file.write_text("203.0.113.42\nnot-valid-entry\n", encoding="utf-8")

            report, code = threat_check.run_threat_scan(
                root_dir=root,
                ioc_file=ioc_file,
                api_key=MOCK_OTX_TOKEN,
            )
            self.assertEqual(code, threat_check.EXIT_THREATS_DETECTED)
            self.assertEqual(report["status"], threat_check.STATUS_THREATS_DETECTED)
            self.assertEqual(report["invalid_ioc_entries"], ["not-valid-entry"])
            local_hits = [f for f in report["findings"] if f["category"] == "LOCAL_IOC_MATCH"]
            self.assertEqual(len(local_hits), 1)
            self.assertEqual(local_hits[0]["file"], "app/config.py")
            self.assertEqual(local_hits[0]["line"], 2)

    def test_missing_api_key_marks_incomplete_not_safe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('clean')\n", encoding="utf-8")
            ioc_file = root / "malicious_iocs.txt"
            ioc_file.write_text("1.1.1.1\n", encoding="utf-8")

            report, code = threat_check.run_threat_scan(
                root_dir=root,
                ioc_file=ioc_file,
                api_key="",
            )
            self.assertEqual(code, threat_check.EXIT_INCOMPLETE)
            self.assertEqual(report["status"], threat_check.STATUS_INCOMPLETE)
            self.assertTrue(report["incomplete"])

    @patch("threat_intel.threat_check.requests.get")
    def test_source_candidate_extraction_skips_code_expressions(self, mock_get: MagicMock) -> None:
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"pulse_info": {"count": 1, "pulses": [{"name": "Suspicious"}]}}
        mock_get.return_value = resp

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "client.py").write_text(
                "import os\nx = os.path.join('a', 'b')\nhost = 'suspicious-c2.ru'\nlocal = '127.0.0.1'\n",
                encoding="utf-8",
            )
            ioc_file = root / "malicious_iocs.txt"
            ioc_file.write_text("# empty\n", encoding="utf-8")

            report, code = threat_check.run_threat_scan(
                root_dir=root,
                ioc_file=ioc_file,
                api_key=MOCK_OTX_TOKEN,
            )
            self.assertEqual(code, threat_check.EXIT_THREATS_DETECTED)
            # Only suspicious-c2.ru should be queried, not os.path.join or 127.0.0.1
            self.assertEqual(mock_get.call_count, 1)
            queried = [r["indicator"] for r in report["otx_results"]]
            self.assertEqual(queried, ["suspicious-c2.ru"])


if __name__ == "__main__":
    unittest.main()
