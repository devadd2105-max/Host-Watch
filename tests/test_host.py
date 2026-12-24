import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from hostwatch import detect
from hostwatch.__main__ import main
from hostwatch.events import flat


def sysmon(i, **kw):
    return flat(dict(EventID=i, Channel="Microsoft-Windows-Sysmon/Operational", Hostname="PC1.lab", UtcTime="2026-12-01 10:00:00", **kw))


def proc(cmd, image="C:\\Windows\\System32\\cmd.exe", parent="C:\\Windows\\explorer.exe", t="2026-12-01 10:00:00"):
    return dict(sysmon(1, CommandLine=cmd, Image=image, ParentImage=parent), _time=t)


def found(*events):
    return [f for f in detect.run(events)["findings"] if f["severity"] != "low"]


class Rules(unittest.TestCase):
    def test_quoted_program_path_still_matches(self):
        f = found(proc('"C:\\windows\\system32\\reg.exe" save HKLM\\sam sam'))
        self.assertEqual(f[0]["technique"], "T1003.002")

    def test_caret_disguise_is_seen_and_evidence_keeps_it(self):
        f = found(proc("wev^tutil c^l Security"))
        self.assertEqual(f[0]["technique"], "T1685.005")
        self.assertIn("wev^tutil", f[0]["evidence"])

    def test_web_server_starting_a_shell(self):
        f = found(proc("cmd /c whoami", parent="c:\\windows\\system32\\inetsrv\\w3wp.exe"))
        self.assertIn("T1505.003", [x["technique"] for x in f])

    def test_run_key_with_hidden_command_but_not_a_normal_one(self):
        key = "HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
        self.assertTrue(found(sysmon(13, TargetObject=key, Details="powershell.exe -w hidden", Image="a.exe")))
        self.assertFalse(found(sysmon(13, TargetObject=key, Details="C:\\Program Files\\App\\app.exe", Image="a.exe")))

    def test_split_strings_in_a_script(self):
        f = found(flat({"EventID": 4104, "ScriptBlockText": "[Ref].Assembly.GetType('System.Management.Automation.Am'+'siUtils')"}))
        self.assertEqual(f[0]["technique"], "T1685")

    def test_lsass_reader(self):
        ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        bad = sysmon(10, SourceImage=ps, TargetImage="C:\\Windows\\system32\\lsass.exe", GrantedAccess="0x1010", CallTrace="ntdll|UNKNOWN(1)")
        ok = sysmon(10, SourceImage="C:\\Windows\\system32\\svchost.exe", TargetImage="C:\\Windows\\system32\\lsass.exe", GrantedAccess="0x1000", CallTrace="")
        self.assertEqual(len(found(bad)), 1)
        self.assertEqual(found(ok), [])

    def test_dcsync_by_a_person_not_by_a_domain_controller(self):
        p = "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}"
        self.assertTrue(found(flat({"EventID": 4662, "Properties": p, "SubjectUserName": "bob"})))
        self.assertFalse(found(flat({"EventID": 4662, "Properties": p, "SubjectUserName": "DC01$"})))

    def test_single_survey_command_is_low_several_are_medium(self):
        one = [proc("net user", image="C:\\Windows\\System32\\net.exe")]
        self.assertEqual(found(*one), [])
        many = one + [proc(c, t=f"2026-12-01 10:0{n}:00") for n, c in enumerate(["whoami /all", "nltest /dclist:x"], 1)]
        self.assertEqual(found(*many)[0]["technique"], "T1087")

    def test_repeats_are_folded(self):
        e = proc("wevtutil cl Security")
        self.assertEqual(found(e, e, e)[0]["count"], 3)

    def test_passwords_are_not_repeated_in_findings(self):
        f = found(proc("net user /add backdoor Sup3rSecret"), proc("Rubeus.exe asktgt /user:a /rc4:0123456789abcdef /ptt"))
        text = json.dumps(f)
        self.assertNotIn("Sup3rSecret", text)
        self.assertNotIn("0123456789abcdef", text)


class Cli(unittest.TestCase):
    def test_check_writes_alerts_and_fails_on_high(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.json")
            with open(p, "w") as fh:
                fh.write(json.dumps({"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "PC1",
                                     "CommandLine": "wevtutil cl System", "UtcTime": "2026-12-01 10:00:00"}) + "\nnot json\n")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["check", d, "--format", "alerts", "--fail-on", "high"])
            self.assertEqual(code, 1)
            a = json.loads(out.getvalue().splitlines()[0])
            self.assertEqual((a["schema"], a["tool"], a["layer"]), ("defence-alert/1", "host-watch", "endpoint"))


if __name__ == "__main__":
    unittest.main()
