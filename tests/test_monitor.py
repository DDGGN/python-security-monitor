"""Небольшие проверки анализатора. Запуск: python -m unittest discover -s tests -v"""

import json
import tempfile
import unittest
from pathlib import Path

from monitor import analyze, load_kev, read_logs, save_results


class SecurityMonitorTests(unittest.TestCase):
    def test_read_logs_ignores_empty_comments_and_bad_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            logfile = Path(folder) / "sample.log"
            logfile.write_text(
                "# comment\n\n10.0.0.1 failed\n10.0.0.2 success CVE-2021-44228\n"
                "not-an-ip failed\n10.0.0.1 WRONG\n10.0.0.1 failed UNKNOWN\n",
                encoding="utf-8",
            )
            events, skipped = read_logs(logfile)
            self.assertEqual(len(events), 2)
            self.assertEqual(skipped, 3)
            self.assertEqual(events[1]["cve"], "CVE-2021-44228")

    def test_suspicious_ip_and_cve_demo(self):
        known, info = load_kev(demo=True)
        events = [
            {"ip": "10.0.0.1", "status": "failed", "cve": None},
            {"ip": "10.0.0.1", "status": "failed", "cve": None},
            {"ip": "10.0.0.1", "status": "failed", "cve": "CVE-2021-44228"},
            {"ip": "10.0.0.2", "status": "success", "cve": None},
        ]
        report, ips, failures, successes = analyze(events, 0, known, info)
        self.assertEqual(report["suspicious_ips"], ["10.0.0.1"])
        self.assertEqual(report["failed_total"], 3)
        self.assertEqual(report["success_total"], 1)
        self.assertEqual(report["cve_checks"][0]["in_cisa_kev"], True)
        self.assertEqual(len(report["alerts"]), 2)
        self.assertEqual((ips, failures["10.0.0.1"], successes["10.0.0.2"]), (["10.0.0.1", "10.0.0.2"], 3, 1))

    def test_offline_api_is_not_reported_as_safe(self):
        events = [{"ip": "10.0.0.1", "status": "failed", "cve": "CVE-2021-44228"}]
        info = {"status": "unavailable", "source": None, "version": None}
        report, _, _, _ = analyze(events, 0, {}, info)
        self.assertIsNone(report["cve_checks"][0]["in_cisa_kev"])
        self.assertEqual(report["alerts"], [])

    def test_creates_required_report_files(self):
        events = [{"ip": "10.0.0.1", "status": "failed", "cve": None}]
        info = {"status": "not_needed", "source": None, "version": None}
        report, ips, failures, successes = analyze(events, 0, {}, info)
        with tempfile.TemporaryDirectory() as folder:
            output_dir = Path(folder) / "output"
            save_results(report, ips, failures, successes, output_dir)
            for name in ("report.json", "report.csv", "alerts.txt", "chart.png"):
                self.assertTrue((output_dir / name).is_file(), name)
            data = json.loads((output_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(data["events_total"], 1)


if __name__ == "__main__":
    unittest.main()
