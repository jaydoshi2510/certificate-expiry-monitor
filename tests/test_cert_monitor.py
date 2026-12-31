import json
import subprocess
import sys
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cert_monitor import check_rows, owner_summary, parse_date

AS_OF = date(2026, 12, 25)


def row(host="a.example.com", expires="2027-06-01", owner="it", auto="no", service="web"):
    return {"hostname": host, "service": service, "issuer": "CA",
            "expires_on": expires, "owner": owner, "auto_renew": auto}


class CheckTests(unittest.TestCase):
    def test_clean_certificate(self):
        findings, clean = check_rows([row()], AS_OF)
        self.assertEqual((findings, clean), ([], 1))

    def test_expired_is_critical(self):
        findings, _ = check_rows([row(expires="2026-12-20")], AS_OF)
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].days_left, -5)

    def test_critical_boundary(self):
        findings, _ = check_rows([row(expires="2027-01-01")], AS_OF)
        self.assertEqual(findings[0].severity, "critical")

    def test_warning_window(self):
        findings, _ = check_rows([row(expires="2027-01-20")], AS_OF)
        self.assertEqual([f.severity for f in findings], ["warning"])

    def test_just_outside_warning_window_is_clean(self):
        findings, clean = check_rows([row(expires="2027-01-25")], AS_OF)
        self.assertEqual((findings, clean), ([], 1))

    def test_missing_expiry_is_critical(self):
        findings, _ = check_rows([row(expires="")], AS_OF)
        self.assertEqual(findings[0].severity, "critical")

    def test_invalid_expiry_is_critical(self):
        findings, _ = check_rows([row(expires="next spring")], AS_OF)
        self.assertEqual(findings[0].severity, "critical")

    def test_missing_owner_warns(self):
        findings, _ = check_rows([row(owner="")], AS_OF)
        self.assertIn("no owner", findings[0].message)

    def test_duplicate_warns(self):
        findings, _ = check_rows([row(), row()], AS_OF)
        self.assertEqual(len(findings), 1)
        self.assertIn("more than once", findings[0].message)

    def test_same_host_different_service_is_not_duplicate(self):
        findings, clean = check_rows([row(), row(service="api")], AS_OF)
        self.assertEqual((findings, clean), ([], 2))

    def test_stuck_auto_renew_warns(self):
        findings, _ = check_rows([row(expires="2027-01-05", auto="yes")], AS_OF)
        self.assertTrue(any("auto-renew" in f.message for f in findings))

    def test_auto_renew_far_from_expiry_is_quiet(self):
        findings, clean = check_rows([row(auto="yes")], AS_OF)
        self.assertEqual((findings, clean), ([], 1))

    def test_custom_thresholds(self):
        findings, _ = check_rows([row(expires="2027-02-01")], AS_OF,
                                 warn_days=60, critical_days=40)
        self.assertEqual(findings[0].severity, "critical")

    def test_findings_sorted_critical_first_by_days(self):
        rows = [row("warn.example.com", "2027-01-20"),
                row("soon.example.com", "2026-12-28"),
                row("gone.example.com", "2026-12-01")]
        findings, _ = check_rows(rows, AS_OF)
        self.assertEqual([f.hostname for f in findings],
                         ["gone.example.com", "soon.example.com", "warn.example.com"])

    def test_finding_carries_owner(self):
        findings, _ = check_rows([row(expires="2026-12-20", owner="network-team")], AS_OF)
        self.assertEqual(findings[0].owner, "network-team")

    def test_missing_owner_groups_as_unassigned(self):
        findings, _ = check_rows([row(expires="2026-12-20", owner="")], AS_OF)
        self.assertTrue(all(f.owner == "(unassigned)" for f in findings))

    def test_owner_summary_groups_and_sorts_by_critical(self):
        rows = [row("a.example.com", "2027-01-20", owner="platform"),
                row("b.example.com", "2026-12-20", owner="network-team"),
                row("c.example.com", "2026-12-28", owner="network-team")]
        findings, _ = check_rows(rows, AS_OF)
        summary = owner_summary(findings)
        self.assertEqual(summary[0]["owner"], "network-team")
        self.assertEqual(summary[0]["critical"], 2)
        self.assertEqual(summary[0]["total"], 2)
        self.assertEqual(summary[1], {"owner": "platform", "critical": 0,
                                      "warning": 1, "total": 1})

    def test_owner_summary_empty_when_clean(self):
        findings, _ = check_rows([row()], AS_OF)
        self.assertEqual(owner_summary(findings), [])

    def test_parse_date(self):
        self.assertEqual(parse_date("2027-01-01"), date(2027, 1, 1))
        self.assertIsNone(parse_date(""))
        self.assertIsNone(parse_date("01/01/2027"))


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        root = Path(__file__).resolve().parents[1]
        return subprocess.run([sys.executable, str(root / "cert_monitor.py"), *args],
                              capture_output=True, text=True)

    def test_sample_exit_code_and_output(self):
        root = Path(__file__).resolve().parents[1]
        result = self.run_cli(str(root / "data/sample_certificates.csv"),
                              "--as-of", "2026-12-25")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Certificates: 6", result.stdout)
        self.assertIn("By owner (route the renewal work):", result.stdout)

    def test_json_output(self):
        root = Path(__file__).resolve().parents[1]
        result = self.run_cli(str(root / "data/sample_certificates.csv"),
                              "--as-of", "2026-12-25", "--json")
        data = json.loads(result.stdout)
        self.assertEqual(data["certificates"], 6)
        self.assertGreater(data["critical"], 0)
        self.assertIn("by_owner", data)
        owners = {entry["owner"] for entry in data["by_owner"]}
        self.assertIn("(unassigned)", owners)

    def test_missing_file_exit_2(self):
        self.assertEqual(self.run_cli("nope.csv").returncode, 2)


if __name__ == "__main__":
    unittest.main()
