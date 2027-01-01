import csv
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import audit_mail_dns as dns_audit
import clean_email_list as cleaner


class TestMailDnsAudit(unittest.TestCase):
    def test_validate_domain_blocks_unsafe_inputs(self):
        self.assertEqual(dns_audit.validate_domain("https://Example.COM/pricing"), "example.com")
        for bad in ("localhost", "127.0.0.1", "10.0.0.1", "service.internal", "not a domain"):
            with self.assertRaises(ValueError):
                dns_audit.validate_domain(bad)

    def test_audit_scores_full_setup_at_100(self):
        def fake_resolver(host: str, rtype: str) -> list[str]:
            if rtype == "MX":
                return ["10 mail.example.com."]
            if host == "example.com" and rtype == "TXT":
                return ["v=spf1 include:_spf.example.net ~all"]
            if host == "_dmarc.example.com" and rtype == "TXT":
                return ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
            if host == "_mta-sts.example.com" and rtype == "TXT":
                return ["v=STSv1; id=20270101"]
            return []

        report = dns_audit.audit_domain("example.com", resolver=fake_resolver)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A")

    def test_audit_penalizes_missing_dmarc_and_excessive_spf_lookups(self):
        many_includes = " ".join(f"include:s{i}.example.net" for i in range(11))

        def fake_resolver(host: str, rtype: str) -> list[str]:
            if rtype == "MX":
                return ["10 mx.example.com."]
            if host == "example.com" and rtype == "TXT":
                return [f"v=spf1 {many_includes} ~all"]
            return []

        report = dns_audit.audit_domain("example.com", resolver=fake_resolver)
        self.assertEqual(report["score"], 40)
        self.assertEqual(report["grade"], "D")
        statuses = {c["check"]: c["status"] for c in report["checks"]}
        self.assertEqual(statuses["SPF"], "warn")
        self.assertEqual(statuses["DMARC"], "missing")

    def test_audit_dmarc_none_vs_quarantine(self):
        def fake_none(host: str, rtype: str) -> list[str]:
            if rtype == "MX":
                return ["10 mx.example.com."]
            if host == "example.com" and rtype == "TXT":
                return ["v=spf1 include:_spf.example.net -all"]
            if host == "_dmarc.example.com":
                return ["v=DMARC1; p=none;"]
            return []

        report = dns_audit.audit_domain("example.com", resolver=fake_none)
        self.assertEqual(report["score"], 78)
        self.assertEqual(report["grade"], "B")


class TestEmailListCleaner(unittest.TestCase):
    def test_classifies_all_six_statuses(self):
        rows, counts = cleaner.classify_emails(cleaner.SAMPLE_LIST)
        self.assertEqual(len(rows), 6)
        self.assertEqual(
            counts,
            {"valid": 1, "typo": 1, "disposable": 1, "role": 1, "duplicate": 1, "invalid": 1},
        )
        typo_row = next(r for r in rows if r["status"] == "typo")
        self.assertIn("user@gmail.com", typo_row["note"])

    def test_csv_formula_neutralization(self):
        self.assertEqual(cleaner.csv_safe_cell("=CMD()"), "'=CMD()")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.csv"
            cleaner.write_csv(
                [{"email": "=SUM(A1:A2)", "status": "invalid", "note": "@bad"}],
                out,
            )
            with out.open("r", encoding="utf-8", newline="") as fh:
                data = list(csv.reader(fh))
            self.assertEqual(data[1][0], "'=SUM(A1:A2)")
            self.assertEqual(data[1][2], "'@bad")


if __name__ == "__main__":
    unittest.main()
