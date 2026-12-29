#!/usr/bin/env python3
"""tools/audit.py on made-up audits, plans and results: python3 lab/proxmox/tests/audit-tool.py   (needs only Python 3 and git)"""
import json, os, subprocess, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(os.path.dirname(HERE), "tools")
sys.path.insert(0, TOOLS)
import audit, misses

RULE = "=" * 100
WIN = """Sec 'ACCOUNTS'
if ($IsDC -and (Get-Command x)) {
    Sec 'AD GROUPS (nested)'
}
Sec 'FILES (media, tools)'
Sec 'SECTIONS: time taken, and any that failed or were skipped'
Sec "FLAGS ($($flags.Count)) - paste. Took $([int]1) s"
"""
LIN = """section() { printf x; }
sec "R1 First: one"
sec "R2 Second (more)"
if [[ $x ]]; then
  sec "R3 Only sometimes"
fi
section "PRIORITISED FINDINGS (P1 ...)  - took $((1)) min"
line "RECON COMPLETE: all sections ran, $((1)) min ($((1)) s)"
"""


def wsec(t, body=""):
    return f"\n{RULE}\n{t}\n{RULE}\n{body}"


def win(dc=False, parts=None, flags=(), tail="", said=None):
    a = f"Full audit now  Windows  DC={dc}\n"
    for t in parts or ["ACCOUNTS", "FILES (media, tools)", "SECTIONS: time taken, and any that failed or were skipped"]:
        a += wsec(t, tail if t.startswith("SECTIONS") else "  something\n" + "".join(f"  !! {f[3:]}\n" for f in flags))   # the priority is only in the list at the end
    return a + wsec(f"FLAGS ({len(flags) if said is None else said}) - paste. Took 42 s", "".join(f"!! {f}\n" for f in flags))


def lin(secs=("R1 First: one", "R2 Second (more)"), body="", end=True, done=True, lst=""):
    a = "".join(f"\n== {s} ==\n      x\n" for s in secs) + body
    if end:
        a += "\n== PRIORITISED FINDINGS (P1 ...)  - took 5 min ==\n" + lst
    return a + ("      RECON COMPLETE: all sections ran, 5 min (301 s)\n" if done else "")


class Verify(unittest.TestCase):
    def v(self, script, text, **k):
        return audit.verify(script, text, **k)

    def test_complete(self):
        r = self.v(WIN, win(flags=["P1 a", "P2 b", "P2 c"]))
        self.assertEqual((r["complete"], r["run"], r["expected"], r["sec"], r["p1"], r["p2"], r["p3"]), (True, 3, 3, 42, 1, 2, 0))
        r = self.v(LIN, lin())
        self.assertEqual((r["complete"], r["run"], r["expected"], r["sec"]), (True, 2, 2, 301))

    def test_domain_controller_needs_its_sections(self):
        r = self.v(WIN, win(dc=True))
        self.assertEqual((r["complete"], r["expected"], r["missing"]), (False, 4, ["AD GROUPS (nested)"]))
        self.assertTrue(self.v(WIN, win(dc=True, parts=["ACCOUNTS", "AD GROUPS (nested)", "FILES (media, tools)", "SECTIONS: time"]))["complete"])

    def test_cut_off(self):
        self.assertFalse(self.v(LIN, lin(end=False, done=False))["complete"])
        self.assertIn("the completion line", self.v(LIN, lin(done=False))["missing"])
        self.assertEqual(self.v(LIN, lin(secs=["R1 First: one"]))["missing"], ["R2 Second (more)"])
        self.assertIn("part of the findings list", self.v(WIN, win(flags=["P1 a", "P2 b"]).rsplit("!! ", 1)[0])["missing"])
        self.assertTrue(self.v(WIN, win(flags=["P1 a", "P2 b"], said=9))["complete"], "the heading counts repeats, the list does not")
        self.assertFalse(self.v(WIN, win().split("FLAGS")[0])["complete"])

    def test_nothing_is_not_complete(self):
        for s, a in ((LIN, ""), (LIN, None), (WIN, ""), ("", lin()), (None, None)):
            self.assertFalse(self.v(s, a)["complete"])

    def test_new_section_in_the_script_is_expected_at_once(self):
        self.assertEqual(self.v(LIN + 'sec "R9 New one"\n', lin())["missing"], ["R9 New one"])

    def test_optional_section(self):
        r = self.v(LIN, lin(secs=("R1 First: one", "R2 Second (more)", "R3 Only sometimes")))
        self.assertEqual((r["complete"], r["run"], r["expected"]), (True, 3, 3))

    def test_failed_and_skipped(self):
        t = "      0 s  ACCOUNTS\n     12 s  FILES (media, tools)   FAILED 2x: denied\n      0 s  SWEEP   skipped: no script\n"
        r = self.v(WIN, win(tail=t))
        self.assertEqual((r["failed"], r["skipped"]), (["FILES"], ["SWEEP"]))
        b = "\n== R3 Only sometimes ==\n[R] [REPORT - human decision] SECTION FAILED: no list\n[R] [INFO] SKIPPED: no tool\n"
        r = self.v(LIN, lin(body=b), outtext="== R2 Second (more) ==\n./recon.sh: line 9: x: unbound variable\n")
        self.assertEqual((sorted(r["failed"]), r["skipped"], r["complete"]), (["R2", "R3"], ["R3"], True))

    def test_own_count_and_groups(self):
        lst = "      P1: 1\n      P2: 9\n      P3: 700\n    1  P1  a b c\n    2  P2  9x file (..) (grouped; every one is in the log)   e.g. x\n"
        r = self.v(LIN, lin(lst=lst))
        self.assertEqual((r["p1"], r["p2"], r["p3"]), (1, 9, 700))
        self.assertEqual(audit.findings(lin(lst=lst), False), {"a b c": 1})

    def test_repeats_folded_into_one_line(self):
        script = WIN + 'W "  ($(@($flags).Count) findings in $(@($groups).Count) groups; P1 0"\n'
        above = "".join(f"  !! file {i} is open\n" for i in range(12)) + "  !! b\n"
        lst = "!! P1 (12x) file 0 is open   ... and 11 more like it (all listed above)\n!! P2 b\n"
        end = "  (13 findings in 2 groups; P1 1, P2 1, P3 0 groups)\n"
        text = win(tail=above, said=20) + lst
        self.assertEqual(self.v(script, text + end)["missing"], [])
        self.assertIn("part of the findings list", self.v(script, text)["missing"], "cut off before the total")
        self.assertIn("part of the findings list", self.v(script, text.replace("!! P2 b\n", "") + end)["missing"], "a line is gone")

    def test_encodings(self):
        with tempfile.TemporaryDirectory() as d:
            for enc in ("utf-8-sig", "utf-16", "utf-8"):
                p = os.path.join(d, enc)
                with open(p, "w", encoding=enc, newline="\r\n") as f:
                    f.write(win())
                self.assertTrue(audit.verify(WIN, audit.read(p))["complete"], enc)


def judge(ctype, plan, flags, lines, title="t"):
    return audit.judge(ctype, audit.targets(ctype, plan, title, ""), flags, lines, title)[0]


class Judge(unittest.TestCase):
    def test_path(self):
        p = ["write /opt/madeup/run.sh"]
        self.assertEqual(judge("file.prohibited", p, {"file from no package: /opt/madeup/run.sh": 2}, []), "flagged")
        self.assertEqual(judge("file.prohibited", p, {}, ["  1 root /opt/madeup/run.sh"]), "shown")
        self.assertEqual(judge("file.prohibited", p, {}, ["  1 root /opt/madeup/run.shx", "/opt/other"]), "notShown")

    def test_spaces_do_not_make_the_search_endless(self):
        p = ['add `        <madeUp mode="Off" />` to C:\\madeup\\web.config']
        t0 = time.time()
        self.assertNotEqual(judge("backdoor.line", p, {}, [" " * 600 + "x", "a " * 400]), "shown")
        self.assertLess(time.time() - t0, 5)
        self.assertEqual(judge("backdoor.line", p, {}, ['  web.config:  <madeUp   mode="Off" />']), "shown")
        self.assertEqual(audit.lit("  a  b c\\ d "), r"a\s+b\s+c\\\s+d")

    def test_whole_names_only(self):
        self.assertNotEqual(judge("service.prohibited", ["ensure service emberd"], {"unit novemberd.service": 1}, ["emberd2"]), "flagged")
        self.assertEqual(judge("service.prohibited", ["ensure service emberd"], {"unit emberd.service": 1}, []), "flagged")

    def test_account_needs_the_right_finding(self):
        p = ["create user zed"]
        self.assertEqual(judge("user.unauthorized", p, {"account not in the README: zed (uid 1005)": 1}, []), "flagged")
        self.assertEqual(judge("user.unauthorized", p, {"zed has no minimum password age": 3}, []), "unsure")
        self.assertEqual(judge("user.unauthorized", p, {"zed has no minimum password age": 3}, ["zed: 1005"]), "shown")

    def test_registry_value(self):
        p = [r"set HKLM\SOFTWARE\MadeUp\Thing\NoSuchSwitch to 0"]
        self.assertEqual(judge("win.registry", p, {r"x : HKLM:\SOFTWARE\MadeUp\Thing\NoSuchSwitch = '0'": 2}, []), "flagged")
        self.assertEqual(judge("win.registry", p, {}, ["nothing here"]), "notShown")

    def test_shared_file_alone_is_not_enough(self):
        self.assertNotIn(judge("ssh.setting", ["set MadeUpOption = yes in /etc/ssh/sshd_config"], {"/etc/ssh/sshd_config is mode 666": 1}, []), ("flagged", "shown"))

    def test_nothing_to_look_for(self):
        self.assertEqual(judge("forensics.question", [], {"a": 1}, ["b"], "Question"), "unsure")


def row(cid, ctype, title, state, pts, worth, fix="f"):
    return f'<tr><td>{cid}<br><small>{ctype}</small><br>{title}</td><td class="x">{state}</td><td>{pts}</td><td>{worth}</td><td>e</td><td>{fix}</td></tr>'


class Round(unittest.TestCase):
    PLAN = "scenario x\n  one  file.prohibited  t\n      - write /opt/madeup/run.sh\n  two  service.prohibited  t\n      - ensure service madeupd\n  three  package.required  t\n      - none (x)\n"

    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); self.d = self.t.name
        self.put("recon.txt", lin(body="      /opt/madeup/run.sh\n", lst="    1  P1  service from no package: madeupd\n"))
        self.put("debug.html", "<table>" + row("one", "file.prohibited", "A", "fail", 0, 5) + row("two", "service.prohibited", "B", "pass", 5, 5) + row("three", "package.required", "C", "fail", 0, 5)
                 + row("pen", "service.required", "D", "fail", -5, -5) + "</table>")
        self.put("plan.txt", self.PLAN)

    def tearDown(self):
        self.t.cleanup()

    def put(self, name, text):
        with open(os.path.join(self.d, name), "w", encoding="utf-8") as f:
            f.write(text)

    def run_tool(self, *a, ok=True):
        r = subprocess.run([sys.executable, os.path.join(TOOLS, "audit.py"), *a], capture_output=True, text=True)
        self.assertEqual(r.returncode == 0, ok, r.stderr)
        return r.stdout

    def test_coverage_settle_show(self):
        out = self.run_tool("coverage", self.d, "--plan", os.path.join(self.d, "plan.txt"))
        s = json.loads(out)
        self.assertEqual(s["missed"], {misses.category("file.prohibited", {}): dict(flagged=0, shown=1, notShown=0, unsure=0)})
        self.assertEqual(list(s["fixed"].values()), [dict(flagged=1, shown=0, notShown=0, unsure=0)])
        self.assertEqual(s["flaggedP"], {"P1": 1})
        self.assertNotRegex(out, "madeup|one")          # nothing but categories and counts is printed
        s = json.loads(self.run_tool("settle", self.d, "one", "flagged", "P2"))
        self.assertEqual(s["flaggedP"], {"P1": 1, "P2": 1})
        s = json.loads(self.run_tool("coverage", self.d, "--plan", os.path.join(self.d, "plan.txt")))
        self.assertEqual(s["flaggedP"], {"P1": 1, "P2": 1}, "a settled answer survives a second run")
        self.assertIn("one", self.run_tool("show", self.d))

    def test_held_out_has_no_coverage(self):
        os.remove(os.path.join(self.d, "debug.html"))
        self.run_tool("coverage", self.d, ok=False)

    def test_backfill_leaves_the_results_alone(self):
        res = os.path.join(self.d, "results.ndjson"); self.put("audit-script.sh", LIN)
        base = dict(name="n", scenario="madeup", seed=1, os="debian12", score=5, max=10, dir=self.d)
        rows = [dict(base, ts="2026-01-02T00:00:00Z"), dict(base, ts="2026-01-03T00:00:00Z", scenario="held", dir=os.path.join(self.d, "h"), roundKind="held-out", heldOut=True)]
        os.mkdir(rows[1]["dir"])
        self.put("results.ndjson", "".join(json.dumps(r) + "\n" for r in rows)); before = audit.read(res)
        out = os.path.join(self.d, "back.ndjson")
        self.run_tool("backfill", res, "--out", out)
        e = [json.loads(x) for x in audit.read(out).splitlines()]
        self.assertEqual(before, audit.read(res))
        self.assertEqual([x["audit"]["complete"] for x in e], [True, None])
        self.assertIn("auditCoverage", e[0]); self.assertNotIn("auditCoverage", e[1])


if __name__ == "__main__":
    unittest.main()
