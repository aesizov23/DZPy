import json
import tempfile
import unittest
from pathlib import Path

from threat_monitor import (
    analyze_events,
    calculate_risk_score,
    load_suricata_logs,
    risk_level,
)


class ThreatMonitorTests(unittest.TestCase):
    def test_risk_score_uses_three_factors(self):
        score = calculate_risk_score(cvss=10, vt_malicious=5, event_count=3, frequency_threshold=3)
        self.assertEqual(score, 100.0)

    def test_risk_level_boundaries(self):
        self.assertEqual(risk_level(20), "Низкий")
        self.assertEqual(risk_level(30), "Средний")
        self.assertEqual(risk_level(60), "Высокий")
        self.assertEqual(risk_level(80), "Критический")

    def test_analysis_correlates_cve_and_ip(self):
        events = [{
            "src_ip": "203.0.113.5",
            "alert": {"signature": "test CVE-2024-12345", "metadata": {"cve": ["CVE-2024-12345"]}},
        }]
        intel = {"CVE-2024-12345": {"cve": "CVE-2024-12345", "cvss": 9.8, "title": "Example"}}
        results = analyze_events(events, intel)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ip"], "203.0.113.5")
        self.assertEqual(results[0]["cves"], ["CVE-2024-12345"])
        self.assertGreater(results[0]["risk_score"], 0)

    def test_missing_and_malformed_log_does_not_crash(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "eve.json"
            events, issues = load_suricata_logs(path)
            self.assertEqual(events, [])
            self.assertTrue(issues)
            path.write_text('{broken json}\n{"src_ip":"198.51.100.1"}\n', encoding="utf-8")
            events, issues = load_suricata_logs(path)
            self.assertEqual(len(events), 1)
            self.assertEqual(len(issues), 1)


if __name__ == "__main__":
    unittest.main()
