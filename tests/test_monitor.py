"""Тесты не отправляют запросы в сеть и не требуют секретов."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests
import monitor


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.cves = ["CVE-2023-6548", "CVE-2021-44228", "CVE-2023-35671"]
        self.events, self.skipped, self.ignored = monitor.read_suricata(
            monitor.BASE_DIR / "logs" / "eve.json"
        )

    def test_suricata_parsing(self):
        self.assertEqual(len(self.events), 19)
        self.assertEqual(self.skipped, 1)
        self.assertEqual(self.ignored, 2)

    def test_traffic_analysis(self):
        stats, alerts = monitor.analyze_traffic(self.events)
        by_ip = {row["ip"]: row for row in stats}
        self.assertEqual(by_ip["192.168.1.10"]["dns_requests"], 10)
        self.assertEqual(by_ip["192.168.1.10"]["max_dns_per_minute"], 8)
        self.assertEqual(
            {row["ip"] for row in stats if row["suspicious"]},
            {"192.168.1.10", "192.168.1.30"},
        )
        self.assertEqual(len(alerts), 2)

    @patch("monitor.requests.post")
    def test_demo_vulners(self, post):
        documents, status = monitor.load_vulners(self.cves, demo=True)
        checks, alerts = monitor.analyze_vulnerabilities(self.cves, documents, status)
        self.assertEqual(status, "demo")
        self.assertEqual([row["status"] for row in checks],
                         ["high", "high", "below_threshold"])
        self.assertEqual(len(alerts), 2)
        post.assert_not_called()

    @patch.dict(os.environ, {"VULNERS_API_KEY": "test-only"}, clear=True)
    @patch("monitor.requests.post")
    def test_live_vulners_request(self, post):
        response = Mock()
        response.json.return_value = {
            "result": "OK",
            "data": {"documents": {
                self.cves[0]: {"cvss": {"score": 8.1}},
            }},
        }
        post.return_value = response
        documents, status = monitor.load_vulners(self.cves)
        self.assertEqual(status, "live")
        self.assertEqual(monitor.get_cvss(documents[self.cves[0]])[0], 8.1)
        post.assert_called_once_with(
            monitor.VULNERS_URL, headers={"X-Api-Key": "test-only"},
            json={"id": self.cves + ["NVD:" + cve for cve in self.cves],
                  "fields": ["id", "cvss", "cvss3"]},
            timeout=15,
        )
        checks, alerts = monitor.analyze_vulnerabilities(self.cves, documents, status)
        self.assertEqual(checks[1]["status"], "not_found")
        self.assertEqual(len(alerts), 1)

    @patch.dict(os.environ, {"VULNERS_API_KEY": "test-only"}, clear=True)
    @patch("monitor.requests.post")
    def test_free_license_prefixed_ids(self, post):
        cve = self.cves[1]
        post.return_value.json.return_value = {
            "result": "OK", "data": {"documents": {
                "CVELIST:" + cve: {"id": "CVELIST:" + cve,
                    "cvss": {"score": 0.0, "version": "NONE"}, "cvss3": {}},
                "NVD:" + cve: {"id": "NVD:" + cve,
                    "cvss": {"score": 10.0, "version": "3.1"},
                    "cvss3": {"cvssV3": {"baseScore": 10.0, "version": "3.1"}}},
            }},
        }
        documents, status = monitor.load_vulners([cve])
        checks, alerts = monitor.analyze_vulnerabilities([cve], documents, status)
        self.assertEqual(checks[0]["status"], "high")
        self.assertEqual(checks[0]["source_id"], "NVD:" + cve)
        self.assertEqual(checks[0]["cvss"], 10.0)
        self.assertEqual(len(alerts), 1)

    def test_unrated_cvelist_is_not_low_risk(self):
        cve = self.cves[0]
        documents = {"CVELIST:" + cve: {
            "cvss": {"score": 0.0, "version": "NONE"}, "cvss3": {},
        }}
        checks, alerts = monitor.analyze_vulnerabilities([cve], documents, "live")
        self.assertEqual(checks[0]["status"], "score_missing")
        self.assertIsNone(checks[0]["cvss"])
        self.assertEqual(alerts, [])

    def test_fallback_to_valid_cvelist_cvss(self):
        cve = self.cves[0]
        documents = {
            "NVD:" + cve: {"cvss": {"score": 0.0, "version": "NONE"}},
            "CVELIST:" + cve: {"cvss3": {"score": 8.8, "version": "3.1"}},
        }
        checks, alerts = monitor.analyze_vulnerabilities([cve], documents, "live")
        self.assertEqual(checks[0]["source_id"], "CVELIST:" + cve)
        self.assertEqual(checks[0]["cvss"], 8.8)
        self.assertEqual(len(alerts), 1)

    @patch.dict(os.environ, {}, clear=True)
    @patch("monitor.requests.post")
    def test_missing_api_key(self, post):
        documents, status = monitor.load_vulners(self.cves)
        checks, alerts = monitor.analyze_vulnerabilities(self.cves, documents, status)
        self.assertEqual(status, "not_configured")
        self.assertTrue(all(row["status"] == "not_checked" for row in checks))
        self.assertEqual(alerts, [])
        post.assert_not_called()

    @patch.dict(os.environ, {"VULNERS_API_KEY": "test-only"}, clear=True)
    @patch("monitor.requests.post", side_effect=requests.Timeout)
    def test_vulners_timeout(self, post):
        self.assertEqual(monitor.load_vulners(self.cves), ({}, "unavailable"))

    @patch.dict(os.environ, {"VULNERS_API_KEY": "test-only"}, clear=True)
    @patch("monitor.requests.post")
    def test_vulners_error_response(self, post):
        post.return_value.json.return_value = {"result": "error", "data": {}}
        self.assertEqual(monitor.load_vulners(self.cves), ({}, "invalid_response"))

    @patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "test-only",
                            "TELEGRAM_CHAT_ID": "123"}, clear=True)
    @patch("monitor.requests.post")
    def test_telegram_live_and_demo(self, post):
        _, alerts = monitor.analyze_traffic(self.events)
        self.assertEqual(monitor.notify(alerts, demo=True, send_telegram=True),
                         "simulated")
        post.assert_not_called()
        post.return_value.json.return_value = {"ok": True}
        self.assertEqual(monitor.notify(alerts, send_telegram=True), "sent")
        self.assertTrue(post.call_args.args[0].endswith("/sendMessage"))
        self.assertEqual(post.call_args.kwargs["json"]["chat_id"], "123")
        self.assertIn("192.168.1.10", post.call_args.kwargs["json"]["text"])

    @patch.dict(os.environ, {}, clear=True)
    def test_telegram_missing_credentials(self):
        _, alerts = monitor.analyze_traffic(self.events)
        self.assertEqual(monitor.notify(alerts, send_telegram=True), "not_configured")

    @patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": "test-only",
                            "TELEGRAM_CHAT_ID": "123"}, clear=True)
    @patch("monitor.requests.post", side_effect=requests.Timeout)
    def test_telegram_timeout(self, post):
        _, alerts = monitor.analyze_traffic(self.events)
        self.assertEqual(monitor.notify(alerts, send_telegram=True), "failed")

    def test_report_files(self):
        stats, alerts = monitor.analyze_traffic(self.events)
        report = {"ip_stats": stats, "alerts": alerts, "vulnerabilities": []}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            monitor.save_results(report, out)
            self.assertEqual(json.loads((out / "report.json").read_text()),
                             report)
            self.assertTrue((out / "chart.png").read_bytes().startswith(b"\x89PNG"))
            self.assertTrue((out / "report.csv").is_file())
            self.assertTrue((out / "vulnerabilities.csv").is_file())
            self.assertTrue((out / "alerts.txt").is_file())

    def test_empty_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.json"
            path.write_text("")
            events, skipped, ignored = monitor.read_suricata(path)
            stats, alerts = monitor.analyze_traffic(events)
            self.assertEqual((stats, alerts, skipped, ignored), ([], [], 0, 0))
            monitor.save_results({"ip_stats": stats, "alerts": alerts,
                                  "vulnerabilities": []}, Path(tmp))
            self.assertTrue((Path(tmp) / "chart.png").is_file())


if __name__ == "__main__":
    unittest.main()
