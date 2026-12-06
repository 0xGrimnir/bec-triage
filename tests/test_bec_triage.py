"""Tests for bec_triage. Run from the repo root:  python3 -m unittest -v"""
import csv
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import bec_triage as bt  # noqa: E402

SAMPLES = ROOT / "samples"
DANA = "dana.whitfield@harborline.example"


def run(inputs, *extra):
    out = Path(tempfile.mkdtemp(prefix="bect-"))
    with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
        rc = bt.main([str(i) for i in inputs] + ["-o", str(out), "-q", *extra])
    data = json.loads((out / "findings.json").read_text()) if rc == 0 else None
    return rc, data, out


def users(data):
    return {u["user"]: u for u in data["users"]}


def rules_for(data, user):
    return {f["rule"] for f in data["findings"] if f["user"] == user}


class SampleScenario(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rc, cls.data, cls.out = run([SAMPLES])

    def test_runs_and_writes_outputs(self):
        self.assertEqual(self.rc, 0)
        for f in ("report.html", "findings.json", "findings.csv", "timeline.csv"):
            self.assertTrue((self.out / f).exists(), f)

    def test_verdicts(self):
        u = users(self.data)
        self.assertEqual(u[DANA]["verdict"], "Likely compromised")
        self.assertEqual(u["svc.scanner@harborline.example"]["verdict"], "Likely compromised")
        self.assertEqual(u["marcus.reyes@harborline.example"]["verdict"], "Suspicious")
        self.assertEqual(u["priya.nair@harborline.example"]["verdict"], "Review")
        self.assertNotIn("jon.okafor@harborline.example", u, "benign newsletter rule must stay quiet")

    def test_dana_attack_chain(self):
        r = rules_for(self.data, DANA)
        for rule in ("SI-SESSION", "SI-RISK", "SI-TRAVEL", "ID-CONSENT", "MBX-INBOX-RULE", "MBX-SEARCH",
                     "ID-MFA-CHANGE", "MBX-FORWARDING", "MBX-MASS-DELETE", "MBX-FLAGGED-IP", "SP-ANON-LINK"):
            self.assertIn(rule, r)

    def test_both_inbox_rules_critical(self):
        rules = {f["evidence"]["rule name"]: f["severity"] for f in self.data["findings"]
                 if f["rule"] == "MBX-INBOX-RULE" and f["user"] == DANA}
        self.assertEqual(rules, {".": "critical", "..": "critical"})

    def test_correlation_on_return_visit(self):
        fwd = next(f for f in self.data["findings"] if f["rule"] == "MBX-FORWARDING" and f["user"] == DANA)
        self.assertTrue(any("2026-11-19 13:40" in r for r in fwd["reasons"]), fwd["reasons"])

    def test_spray_success(self):
        f = [f for f in self.data["findings"] if f["rule"] == "SI-SPRAY-SUCCESS"]
        self.assertEqual([x["user"] for x in f], ["svc.scanner@harborline.example"])

    def test_travel_downgraded_for_known_device(self):
        f = next(f for f in self.data["findings"] if f["rule"] == "SI-RARE-COUNTRY"
                 and f["user"] == "priya.nair@harborline.example")
        self.assertEqual(f["severity"], "low")

    def test_actions_note_prior_removal(self):
        acts = users(self.data)[DANA]["actions"]
        self.assertEqual(acts[0]["title"], "Contain the account")
        rm = next(a for a in acts if a["title"] == "Remove inbox rule “.”")
        self.assertIn("Already removed", rm["text"])


class InputFormats(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="bect-in-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _signins_to_portal_csv(self, src, dst):
        recs = json.loads(src.read_text())
        cols = ["Date (UTC)", "Request ID", "User agent", "Correlation ID", "User ID", "User", "Username",
                "Application", "Resource", "IP address", "Location", "Status", "Sign-in error code",
                "Failure reason", "Client app", "Device ID", "Browser", "Operating System", "Compliant",
                "Managed", "Session ID", "Autonomous system  number"]
        with open(dst, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(cols)
            for r in recs:
                loc = r["location"]
                code = r["status"]["errorCode"]
                w.writerow([r["createdDateTime"], r["id"], r["userAgent"], r["correlationId"], r["userId"],
                            r["userDisplayName"], r["userPrincipalName"], r["appDisplayName"],
                            r["resourceDisplayName"], r["ipAddress"],
                            f"{loc['city']}, {loc['state']}, {loc['countryOrRegion']}",
                            "Success" if code == 0 else ("Interrupted" if code in bt.INTERRUPT_CODES else "Failure"),
                            code, r["status"]["failureReason"], r["clientAppUsed"], r["deviceDetail"]["deviceId"],
                            r["deviceDetail"]["browser"], r["deviceDetail"]["operatingSystem"],
                            r["deviceDetail"]["isCompliant"], r["deviceDetail"]["isManaged"], r["sessionId"],
                            r["autonomousSystemNumber"]])

    def test_portal_csv_signins(self):
        self._signins_to_portal_csv(SAMPLES / "signins_interactive.json", self.tmp / "InteractiveSignIns_2026.csv")
        self._signins_to_portal_csv(SAMPLES / "signins_noninteractive.json", self.tmp / "NonInteractiveSignIns_2026.csv")
        shutil.copy(SAMPLES / "ual_export.csv", self.tmp)
        rc, data, _ = run([self.tmp])
        self.assertEqual(rc, 0)
        self.assertEqual(users(data)[DANA]["verdict"], "Likely compromised")
        # no coordinates in the CSV: travel falls back to the country-hop rule
        self.assertIn("SI-TRAVEL", rules_for(data, DANA))
        self.assertIn("SI-SESSION", rules_for(data, DANA))
        self.assertGreater(data["meta"]["counts"]["signins"], 1000)

    def test_ual_json_and_jsonl(self):
        with open(SAMPLES / "ual_export.csv", encoding="utf-8-sig") as fh:
            rows = list(csv.DictReader(fh))
        ads = [json.loads(r["AuditData"]) for r in rows]
        (self.tmp / "ual.json").write_text(json.dumps(ads))
        rc1, d1, _ = run([self.tmp / "ual.json", SAMPLES / "signins_interactive.json",
                          SAMPLES / "signins_noninteractive.json"])
        (self.tmp / "ual.json").unlink()
        (self.tmp / "ual.jsonl").write_text("\n".join(json.dumps({"AuditData": json.dumps(a)}) for a in ads))
        rc2, d2, _ = run([self.tmp / "ual.jsonl", SAMPLES / "signins_interactive.json",
                          SAMPLES / "signins_noninteractive.json"])
        rc3, d3, _ = run([SAMPLES])
        self.assertEqual((rc1, rc2), (0, 0))
        sig = lambda d: sorted((f["rule"], f["user"], f["severity"]) for f in d["findings"])  # noqa: E731
        self.assertEqual(sig(d1), sig(d3))
        self.assertEqual(sig(d2), sig(d3))

    def test_ual_only_still_finds_mailbox_tradecraft(self):
        rc, data, out = run([SAMPLES / "ual_export.csv"])
        self.assertEqual(rc, 0)
        r = rules_for(data, DANA)
        self.assertTrue({"MBX-INBOX-RULE", "ID-CONSENT", "MBX-FORWARDING"} <= r)
        html = (out / "report.html").read_text()
        self.assertIn("No sign-in data", html)

    def test_ual_logons_used_when_no_signin_export(self):
        def logon(i, ip, ok=True):
            return {"CreationTime": f"2026-11-1{i}T12:00:00", "Id": f"l{i}{ip}", "RecordType": 15,
                    "Operation": "UserLoggedIn" if ok else "UserLoginFailed", "UserId": "a@corp.example",
                    "Workload": "AzureActiveDirectory", "ClientIP": ip, "ErrorNumber": "0" if ok else "50126",
                    "ExtendedProperties": [{"Name": "UserAgent", "Value": "python-requests/2.32"}]}
        recs = [logon(i, "198.51.100.5") for i in range(5)] + [logon(6, "192.0.2.66")]
        (self.tmp / "ual.json").write_text(json.dumps(recs))
        rc, data, out = run([self.tmp / "ual.json"])
        self.assertEqual(rc, 0)
        self.assertEqual(data["meta"]["counts"]["signins"], 6)
        self.assertIn("SI-UNUSUAL-UA", rules_for(data, "a@corp.example"))
        self.assertIn("rebuilt from UAL UserLoggedIn", (out / "report.html").read_text())

    def test_time_filter(self):
        rc, data, _ = run([SAMPLES], "--since", "2026-11-20", "--until", "2026-11-21")
        self.assertEqual(rc, 0)
        self.assertNotIn(DANA, {u["user"] for u in data["users"] if u["verdict"] == "Likely compromised"})
        self.assertTrue(all("2026-11-20" <= f["ts"][:10] <= "2026-11-21" for f in data["findings"]))

    def test_duplicate_exports_are_deduplicated(self):
        shutil.copy(SAMPLES / "ual_export.csv", self.tmp / "a.csv")
        shutil.copy(SAMPLES / "ual_export.csv", self.tmp / "b.csv")
        rc, data, _ = run([self.tmp])
        rc0, data0, _ = run([SAMPLES / "ual_export.csv"])
        self.assertEqual(data["meta"]["counts"]["ual"], data0["meta"]["counts"]["ual"])
        self.assertEqual(len(data["findings"]), len(data0["findings"]))

    def test_report_escapes_hostile_content(self):
        hostile = '</script><img src=x onerror=alert(1)>'
        ad = {"CreationTime": "2026-11-18T10:00:00", "Id": "x1", "Operation": "New-InboxRule", "RecordType": 1,
              "UserId": "victim@corp.example", "Workload": "Exchange", "ClientIP": "192.0.2.9:4444",
              "Parameters": [{"Name": "Name", "Value": hostile}, {"Name": "DeleteMessage", "Value": "True"},
                             {"Name": "SubjectContainsWords", "Value": "invoice"}]}
        (self.tmp / "ual.json").write_text(json.dumps([ad]))
        rc, data, out = run([self.tmp / "ual.json"])
        self.assertEqual(rc, 0)
        html = (out / "report.html").read_text()
        self.assertNotIn(hostile, html)
        self.assertEqual(html.count("</script>"), 2)  # only the two real closing tags


class Helpers(unittest.TestCase):
    def test_parse_ts(self):
        cases = {
            "2026-11-18T14:38:47": "2026-11-18T14:38:47Z",
            "2026-11-18T14:38:47.0000000Z": "2026-11-18T14:38:47Z",
            "2026-11-18T09:38:47-05:00": "2026-11-18T14:38:47Z",
            "11/18/2026 2:38:47 PM": "2026-11-18T14:38:47Z",
        }
        for raw, want in cases.items():
            self.assertEqual(bt.iso(bt.parse_ts(raw)), want, raw)
        self.assertIsNone(bt.parse_ts("not a date"))

    def test_norm_ip(self):
        self.assertEqual(bt.norm_ip("192.0.2.1:51515"), "192.0.2.1")
        self.assertEqual(bt.norm_ip("[2001:DB8::1]:443"), "2001:db8::1")
        self.assertEqual(bt.norm_ip("2001:db8::1"), "2001:db8::1")
        self.assertEqual(bt.norm_ip("::ffff:192.0.2.7"), "192.0.2.7")

    def test_rule_scoring_ignores_ordinary_rules(self):
        an = bt.Analyzer([], [], dict(bt.DEFAULTS))
        an.tenant_domains = {"corp.example"}
        sev, _, _ = an._rule_eval("Newsletters", "Newsletters", False, False, [], "", ["news@x.example"])
        self.assertIsNone(sev)
        sev, reasons, _ = an._rule_eval("x", "", False, False, ["evil@relay.example"], "wire", [])
        self.assertEqual(sev, "critical")


if __name__ == "__main__":
    unittest.main()
