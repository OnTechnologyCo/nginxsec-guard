import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import nginxsec_guard  # noqa: E402


class TestNginxSecGuard(unittest.TestCase):
    def test_hardened_nginx_scores_100(self) -> None:
        conf = (ROOT / "samples" / "hardened_nginx.conf").read_text(encoding="utf-8")
        report = nginxsec_guard.audit_nginx_conf(conf)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "HARDENED")
        self.assertEqual(report["findingCount"], 0)

    def test_vulnerable_nginx_catches_all_8_rules(self) -> None:
        conf = (ROOT / "samples" / "vulnerable_nginx.conf").read_text(encoding="utf-8")
        report = nginxsec_guard.audit_nginx_conf(conf)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"NGX-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "VULNERABLE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
