#!/usr/bin/env python3
"""Did a round's deep read-only audit really finish, and did it show what the image was scored on?

  audit.py verify --script Full-Audit.ps1 --audit audit.txt [--out audit.out] [--sec N]     (one JSON object: finished? sections, P1/P2/P3)
  audit.py coverage ROUND_DIR [--plan FILE | --scenario YAML --seed N --bluefire EXE]       after scoring: every check against the audit
  audit.py settle ROUND_DIR CHECK_ID flagged|shown|not-shown|not-applicable [P1|P2|P3]      an answer for a check it was unsure about
  audit.py show ROUND_DIR                                                                   the per-check detail (answers: after scoring only)
  audit.py backfill RESULTS --out FILE [--rounds DIR] [--scenarios DIR --bluefire EXE] [--toolkit CHECKOUT] [--since YYYY-MM-DD]
                                                                                            the same for rounds already in results.ndjson

The deep audit is Full-Audit.ps1 (Windows: audit.txt), recon.sh --deep (Linux: recon.txt) or full-audit.sh (FreeBSD: recon.txt).
The sections it must have are read from the script the guest ran, so sections added to the toolkit are expected at once.

coverage puts each scored check in one of these, for missed and fixed checks apart:
  flagged     a finding of the audit names the check's own target (path, account, service, registry value, package, setting)
  shown       the target is in the audit's text, but no finding names it
  notShown    the target is nowhere in the audit
  unsure      the match is not clear (only the account or only the file is named, or the check names no target): look and `settle` it
Checks that ask to create something (a README task) are left out: an audit cannot show what is not there yet.
Per-check detail goes to ROUND_DIR/audit-coverage.json, which holds answers and stays in the private round folder; what is printed
and what goes in results.ndjson are counts and categories only. Needs only Python 3.
"""
import argparse, collections, datetime as dt, faulthandler, glob, html, json, os, re, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import misses

RESULTS = ("flagged", "shown", "notShown", "unsure")
B, E = r"(?<![A-Za-z0-9_.$-])", r"(?![A-Za-z0-9_$])"      # a whole name: 'ember' is not in 'november' or 'ember2'


def read(path):
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    for bom, enc in ((b"\xff\xfe", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig")):
        if raw.startswith(bom):
            return raw.decode(enc, "replace").replace("\r\n", "\n")
    return re.sub(r"\x1b\[[0-9;]*m", "", raw.decode("utf-8", "replace").replace("\r\n", "\n"))


# ---------------------------------------------------------------- did it finish
def is_windows_script(text):
    return bool(re.search(r"(?m)^\s*Sec\s+['\"]", text))


def wanted_sections(script, dc):
    """[(key, title, required, is the end)] from the script itself. A section inside an if-block counts only when its condition
    is the domain-controller one and the audit says what this machine is; any other conditional section is optional."""
    out, lines = [], script.split("\n")
    win = is_windows_script(script)
    rx = re.compile(r"^(\s*)Sec\s+(['\"])(.+?)\2" if win else r"^(\s*)(?:sec|section)\s+([\"'])(.+?)\2")
    for i, l in enumerate(lines):
        m = rx.match(l)
        if not m:
            continue
        title = re.split(r"\$[\w({]", m.group(3))[0].strip()
        if not title or title.startswith("summary for"):
            continue
        end = title.startswith("FLAGS") if win else "PRIORITISED FINDINGS" in title
        required, indent = True, len(m.group(1).expandtabs(4))
        if indent:
            required, inner = False, indent
            for p in reversed(lines[:i]):
                q = p.expandtabs(4)
                ind = len(q) - len(q.lstrip())
                if p.strip() and ind < inner:
                    inner = ind
                    if re.match(r"\s*if\s*\(.*\$IsDC\b", p) and dc is not None and not re.search(r"(-not\s*|!)\$IsDC|\$IsDC\s+-eq\s+\$false", p):
                        required = dc
                        break
                    if inner == 0:
                        break
        out.append((section_key(title), title, required, end))
    return out


def section_key(title):
    m = re.match(r"([A-Z]\d+)\b", title)
    return m.group(1) if m else re.sub(r"\s+", " ", re.split(r"\s[(-]|:", title)[0]).strip().upper()


def seen_sections(audit, win):
    """[(key, title, body lines)] in the order they ran."""
    out, lines = [], audit.split("\n")
    rule = re.compile(r"={60,}\s*$")
    for i, l in enumerate(lines):
        t = None
        if win:
            if l.strip() and 0 < i < len(lines) - 1 and rule.match(lines[i - 1]) and rule.match(lines[i + 1]):
                t = l.strip()
        else:
            m = re.match(r"^== (.+) ==\s*$", l)
            t = m and m.group(1)
        if t:
            out.append((section_key(t), t, []))
        elif out and l.strip() and not rule.match(l):
            out[-1][2].append(l)
    return out


def findings(audit, win):
    """{text: priority} of every finding, from the list at the end and (Linux, FreeBSD) the lines above it."""
    out = {}
    for l in audit.split("\n"):
        m = re.match(r"!! P(\d) (.+)", l) if win else re.match(r"\s+\d+\s+P(\d)\s+(.+)", l) or re.match(r"\S+ \[[^\]]+\] \[REPORT[^\]]*\] \[P(\d)\] (.+)", l)
        if m:
            t = m.group(2).strip()
            if re.match(r"\d+x .*\(grouped; ", t):   # repeats shown as one line: each of them is in the text above
                continue
            out[t] = min(int(m.group(1)), out.get(t, 9))
    return out


def verify(script, audit, outtext=None, sec=None):
    r = dict(complete=False, run=0, expected=0, missing=[], failed=[], skipped=[], empty=[], sec=sec, p1=0, p2=0, p3=0)
    if not script:
        r["why"] = "the audit script could not be read in the guest"
    win = is_windows_script(script or "")
    audit = audit or ""
    if not script:
        win = bool(re.search(r"(?m)^FLAGS \(\d+\)", audit)) or "Full audit " in audit[:200]
    m = re.search(r"\bDC=(True|False)\b", audit[:2000])
    want = wanted_sections(script or "", None if not m else m.group(1) == "True")
    seen = seen_sections(audit, win)
    have = {k for k, _, _ in seen}
    body = [w for w in want if not w[3]]
    need = {k: t for k, t, req, _ in body if req}
    known = {k for k, _, _, _ in body}
    r["expected"] = len(need) + len({k for k in known if k in have and k not in need})   # an optional section that ran was expected to
    r["run"] = len(have & known)
    r["missing"] = [t for k, t in need.items() if k not in have]
    ended = any((t.startswith("FLAGS") if win else "PRIORITISED FINDINGS" in t) for _, t, _ in seen)
    if not ended:
        r["missing"].append("the findings list at the end")
    r["empty"] = [k for k, t, b in seen if k in known and not b]   # nothing at all under it: maybe nothing to say, maybe a silent failure
    # What the script itself reports as failed or skipped, and shell errors that only reached the terminal.
    for k, t, b in seen:
        for l in b:
            m = re.match(r"\s+\d+ s\s+(.+?)\s{3}(FAILED \d+x|skipped)\b", l) if win else re.search(r"SECTION (FAILED): |\b(SKIPPED): ", l)
            if m:
                r["failed" if "FAILED" in m.group(0) else "skipped"].append(section_key(m.group(1)) if win else k)
    if not win:
        cur = "start"
        for l in (outtext or "").split("\n"):
            m = re.match(r"^== (.+) ==\s*$", l)
            if m:
                cur = section_key(m.group(1))
            elif re.search(r"\.sh: line \d+: .*(unbound variable|syntax error|bad substitution|command not found|[Pp]ermission denied)", l):
                r["failed"].append(cur)
    for k in ("failed", "skipped"):
        r[k] = list(dict.fromkeys(r[k]))
    text = (outtext or "") + "\n" + audit
    m = re.findall(r"Took (\d+) s\b", audit) if win else re.findall(r"COMPLETE: all sections ran.*\((\d+) s\)", text) or re.findall(r"deep audit took (\d+) s", text)
    if m:
        r["sec"] = int(m[-1])
    elif r["sec"] is None:
        m = re.findall(r"took (\d+) min", audit)
        r["sec"] = 60 * int(m[-1]) if m else None
    f = findings(audit, win)
    told = dict(re.findall(r"(?m)^\s+P([123]): (\d+)\s*$", audit))   # the audit's own count, when it prints one
    for p in (1, 2, 3):
        r[f"p{p}"] = int(told.get(str(p), sum(v == p for v in f.values())))
    if win and ended:   # every finding of the text above is in the list at the end (repeats once): otherwise the file was cut off
        above, _, below = audit.rpartition("\nFLAGS (")
        total = re.search(r"(?m)^\s*\((\d+) findings in \d+ groups;", below)
        if total or "findings in $(" in (script or ""):   # newer audits: repeats are one line with a count, "(12x)", and the last line is the total
            n = sum(int(x or 1) for x in re.findall(r"(?m)^!! P\d (?:\((\d+)x\) )?", below))
            cut = not total or n != int(total.group(1))
        else:
            listed = {x.strip().casefold() for x in re.findall(r"(?m)^!! (?:P\d )?(.*)$", below)}
            cut = any(x.strip().casefold() not in listed for x in re.findall(r"(?m)^  !! (?:P\d )?(.*)$", above))
        if cut:
            r["missing"].append("part of the findings list")
    if not win and re.search(r"COMPLETE: all sections ran", script or "") and "COMPLETE: all sections ran" not in audit:
        r["missing"].append("the completion line")
    r["complete"] = bool(need) and ended and not r["missing"]
    if not r["complete"] and "why" not in r:
        r["why"] = "no audit text was saved" if not audit.strip() else f"{len(r['missing'])} part(s) missing"
    return r


# ---------------------------------------------------------------- what a check is about
def read_plan(text):
    """`bluefire plan`: check id -> the lines that say what was planted."""
    out, cur = {}, None
    for l in text.split("\n"):
        m = re.match(r"  (\S+)\s+([a-z]\w*\.\w+|group)\s", l)
        if m:
            cur = out.setdefault(m.group(1), [])
        elif l.startswith("      - ") and cur is not None:
            cur.append(l[8:].strip())
        elif not l.startswith("      "):
            cur = None
    return out


# Lines of the plan that only prepare the machine, or name something that is not the check's target.
NOISE = re.compile(r"^(ensure user \S+ exists$|install (package .+|ufw|the database server) if missing|write Forensics Question|start the task|none \(|record the current)")
NAME = [  # how the plan words the account, service, package or object it is about
    r"^create (?:user|account) (\S+)", r"^ensure user (\S+) exists", r"^(?:remove|set) the password of (\S+)", r"^set the shell of (\S+)", r"^ensure service (\S+)",
    r"^install package (.+)$", r"^install the old (.+?) from ", r"^install (\S+?)=", r"^create scheduled task (.+)$", r"^create (?:automatic|demand-start) service (\S+)",
    r"^create boot task (\S+)", r"^add Run value (.+)$", r"^add (?:HKLM Run value|scheduled task) (\S+)", r"^create BITS job (\S+)", r"^create WMI .* named (.+)$",
    r"certificate \"(.+?)\"", r"^share \S.* as (\S+) with", r"^kldload (\S+)", r"^set secpol (\S+) to", r"^set auditpol (.+?) to", r"^set defender (?:\w+:)?(\S+) to",
    r"^set lsa (\S+) to", r"from source (.+?) to the", r"^set dnsxfer (\S+) to", r"^configure the display manager to log (\S+) in", r"^write ([\w.]+)=", r"^dconf write (\S+)", r"^set (\S+) = \S+ in the \(you\)",
]
PAIR = [r"^add (\S+) to (?:the )?(.+?)(?: group)?$", r"^grant (Se\w+) to (\S+)$", r"^set aduac (\S+?):(\S+) to", r"^set adspn (\S+?):(\S+) to"]
# Settings an audit words in its own way, not by the value's name: a line with these is about the check.
WORDS = {
    "guest.enabled": r"\bguest\b", "policy.pam_nullok": r"\bnullok\b", "policy.pam_remember": r"\bremember\b|password history", "policy.pam_faillock": r"pam_faillock|pam_tally|\bdeny\s*=|unlock_time",
    "policy.pam_pwquality": r"pwquality|cracklib", "firewall.ufw_enabled": r"\bufw\b.*(inactive|disabled|not )|firewall.*(off|inactive|not )", "firewall.ufw_default": r"DEFAULT_INPUT_POLICY|default.*incoming",
    "bsd.pf_enabled": r"pf_enable|\bpf\b.*(not |off|disabled)", "win.boot_dep": r"\bDEP\b|\bnx\b", "win.exploit_protection": r"Control Flow|\bCFG\b",
    "win.smb1": r"\bSMB ?v?1\b", "win.rdp_nla": r"\bNLA\b|UserAuthentication", "win.uac": r"\bUAC\b|EnableLUA", "win.smartscreen": r"SmartScreen", "win.remote_assistance": r"Remote Assistance|fAllowToGetHelp",
    "win.blank_passwords": r"LimitBlankPasswordUse|blank password", "win.autologon": r"AutoAdminLogon|auto-?logon", "win.local_policy_updates": r"NoAutoUpdate|automatic updates?", "win.ad_adminsdholder": r"AdminSDHolder",
    "win.dns_zone_transfer": r"zone transfer|SecureSecondaries", "win.iis": r"directory ?brows|anonymous.*(ftp|iis)|(ftp|iis).*anonymous", "apt.security_repo": r"security (repository|updates|source)",
    "mysql.account": r"mysql|mariadb",
}
WORDS_PLAN = {"win.iis": {"directoryBrowse": r"directory ?brows", "ftpAnonymous": r"anonymous"}, "mysql.account": {"'root'@'%'": r"root.*%|remote root", "''@": r"anonymous"},
              "win.defender": {"DisableRealtimeMonitoring": r"real-?time (protection|monitoring)|\bRT (True|False)", "MAPSReporting": r"\bMAPS\b", "PUAProtection": r"\bPUA\b", "DisableBehaviorMonitoring": r"behavio(u)?r monitor",
                               "DisableScriptScanning": r"script scan", "DisableArchiveScanning": r"archive scan", "DisableIOAVProtection": r"\bIOAV\b", "Exclusion": r"Defender Exclusion"}}
# An account's name turns up in findings about other things: these say the line is about this kind of check.
ASPECT = {
    "user.unauthorized": r"not (listed|in the readme|authori[sz]ed)|unauthori[sz]ed|unlisted|unknown account|extra account|created|hidden", "user.hidden_uid0": r"\bUID 0|uid=0", "user.system_shell": r"shell",
    "user.empty_password": r"(empty|blank|no) password|password (is )?(empty|blank|not required)|without a password|PASSWD_NOTREQD", "user.weak_password": r"(weak|common|obvious|guess)\w* password|password (is )?(weak|obvious|common)",
    "admin.unauthorized": r"admin|sudo|wheel|root group|privileged", "win.group_member": r"admin|operators|group|member", "win.user_right": r"right|privilege|Se[A-Z]\w+", "autologin.unauthorized": r"auto-?log",
    "backdoor.authorized_key": r"authorized_keys|ssh key|key\(s\)", "win.ad_account": r"password|pre-?auth|delegat|encrypt|DES|expire", "win.ad_spn": r"\bSPN\b|Kerberoast", "win.ad_adminsdholder": r"AdminSDHolder",
}
ACCOUNT = re.compile(r"^(user|admin|autologin)\.|^win\.(group_member|user_right|ad_)")
NOT_AUDIT = re.compile(r"^task\.|\.(must_install|keep|required|authorized|you|unchanged)$|^browser\.(default|not_snap)$|^firewall\.ufw_required_rule$|^bsd\.pf_required_rule$")
PATH = re.compile(r"~\w*/[^\s`'\"]+|(?<!\S)~\w+(?=\s|$)|(?<![\w.:/])/(?:[\w.@+-]+/)*[\w.@+-]+|[A-Z]:\\[^\"`<>|:*?\n]+?(?= (?:as|if|with|that|and|referencing|containing|running)\b|[\"`:]|$)")
DULL = {"root", "deny", "none", "true", "false", "admin", "users", "everyone", "yes", "main", "default", "guest", "test", "data", "service", "system", "ssh", "ftp", "web"}
# Files many checks and many findings touch: a finding that names one says nothing about the one setting.
SHARED = {"/etc/profile", "/etc/crontab", "/etc/rc.conf", "/etc/rc.local", "/etc/bash.bashrc", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sysctl.conf", "/etc/login.defs", "/etc/login.conf", "/etc/pf.conf",
          "/etc/pam.d/common-auth", "/etc/pam.d/common-password", "/etc/pam.d/common-session", "/etc/ssh/sshd_config", "/etc/samba/smb.conf", "/etc/ld.so.preload", "/etc/apache2/apache2.conf", "/boot/loader.conf", "/etc/hosts"}
SETTING = re.compile(r"^policy\.|^config\.|\.(setting|rc_conf|periodic|loader_conf|login_conf|dconf)$")   # the file is where the setting lives, not the target
MODE_CHECKS = {"file.permissions", "bsd.chflags", "file.capability", "suid.unauthorized", "win.acl"}   # here the shared file itself is the target


def lit(s):
    # a run of spaces is one \s+: "\s+\s+\s+\s+" on a long line full of spaces searches for hours
    return re.sub(r"(?:\\?\s)+", lambda m: r"\s+", re.escape(s.strip()))


def path_rx(p):
    if re.match(r"[A-Z]:\\", p):
        return lit(p.rstrip("\\ "))
    m = re.match(r"~(\w*)(/.*)?$", p)
    if m:
        who = m.group(1) or r"[^/\\ ]+"
        return (r"/root" if who == "root" else rf"(?:~{m.group(1)}|/home/{who}|/usr/home/{who}|[A-Z]:\\Users\\{who})") + lit((m.group(2) or "").rstrip("/")).replace("/", r"[/\\]")
    return r"(?<![\w.])" + lit(p.rstrip("/"))


def targets(ctype, lines, title="", fix=""):
    """What identifies the check in the audit's text: a list of dicts. A line matches when rx, and also if there is one, are in it.
    file, key = the settings file or registry key the target sits in; weak, shared = too common to prove anything alone."""
    out, planned = [], bool(lines)
    keep = [x for x in lines if not NOISE.search(x)]
    lines = keep or [x for x in lines if ACCOUNT.search(ctype) and x.startswith("ensure user")]
    if not planned:   # no plan (scenario gone or changed): what the title and the fix text name in a recognisable form
        lines = [html.unescape(re.sub(r"<[^>]+>", " ", x)) for x in (title, fix)]
    for l in lines:
        m = re.search(r"\b(HK(?:LM|CU|CR|U|EY_\w+)\\.+?)\\([^\\]+?)(?: to .*|$)", l)
        if m:
            leaf = m.group(1).split("\\")[-1]
            if ctype == "win.firewall_profile":
                p = re.search(r"(Domain|Standard|Private|Public)Profile", m.group(1))
                out.append(dict(rx={"Standard": r"\b(?:Standard|Private)"}.get(p.group(1), r"\b" + p.group(1)) if p else r"EnableFirewall", also=r"firewall"))
            elif m.group(2) in ("Debugger", "(default)", "Start", "ImagePath"):
                out.append(dict(rx=B + lit(leaf)))
            else:
                out.append(dict(rx=B + lit(m.group(2)) + E, key=leaf))
            continue
        pair = next((m for m in (re.search(rx, l) for rx in PAIR) if m), None) if planned else None
        if pair:
            a, b = pair.groups()
            if l.startswith("set aduac"):
                out.append(dict(rx=B + lit(a) + E))
            else:
                out.append(dict(rx=B + lit(a) + E, also=r"admin|sudo|wheel" if "administrators" in b.lower() else lit(b)))
            continue
        m = re.search(r"^(?:set|ensure|comment out) `?([\w.][\w. -]*?)`?(?:\s*=\s*|\s+to\s+|\s+is\s+)\"?(.*?)\"?\s+(?:in|for)\s+(?:the \[\w+\] section of )?(.+)$", l) or re.search(r"^comment out (\S+)()\s+in (.+)$", l)
        if m and "/" not in m.group(1) and not m.group(1).startswith("the "):
            f = PATH.search(m.group(3))
            out.append(dict(rx=B + lit(m.group(1).strip()) + E, file=path_rx(f.group(0)) if f else None))
            continue
        m = re.search(r"(?:\ballows?|\bpasses port|\bport) (\d+)\b", l) if ctype.startswith(("firewall.", "bsd.pf_")) else None
        if m:   # a firewall rule: by its port number or that port's name
            n = m.group(1)
            out.append(dict(rx=rf"(?<![\d.:]){n}(?![\d.])" + (rf"|\b{PORTS[n]}\b" if n in PORTS else ""), also=r"\bufw\b|\ballow|\bpass\b"))
        for m in re.finditer(r"`([^`]{4,})`", l):
            out.append(dict(rx=lit(m.group(1))))
        m = next((m for m in (re.search(rx, l) for rx in NAME) if m), None) if planned else None
        if m:
            n = re.sub(r"^feature:", "", m.group(1).strip())
            out.append(dict(rx=B + lit(n), weak=len(n) < 4 and not ACCOUNT.search(ctype) or n.lower() in DULL))
        for p in PATH.finditer(re.sub(r"`[^`]*`", " ", l)):
            p = p.group(0).strip().rstrip(".,;)")
            if len(p) > 3:
                out.append(dict(rx=path_rx(p) + r"(?![\w-])", shared=(p in SHARED or bool(SETTING.search(ctype))) and ctype not in MODE_CHECKS))
        if not planned and ACCOUNT.search(ctype):
            m = re.search(r"\b(?:user|account|administrator) ([a-z][\w.-]+)|\b([a-z][\w-]+)(?:'s| is not an? admin)", l)
            if m:
                out.append(dict(rx=B + lit(m.group(1) or m.group(2)) + E))
    w = WORDS.get(ctype)
    for k, v in WORDS_PLAN.get(ctype, {}).items():
        if any(k in x for x in lines):
            w = v
    if w:
        out.append(dict(rx=w, words=True))
    return out


COMMONWORDS = set("that with from this have been into only must should user users account accounts file files folder service services package program setting policy windows linux disabled enabled removed allowed required password "
                  "passwords system server local remote does your their other access security secure using when more than after every each".split())


def judge(ctype, tg, flags, lines, title=""):
    """-> (result, priority, the line that decided it, why). flagged and shown are only given for a clear match."""
    if not tg:
        return "unsure", None, "", "the check names no target an audit could show"
    aspect = ASPECT.get(ctype) and re.compile(ASPECT[ctype], re.I)
    shown = doubt = None
    order = [t for t in tg if not t.get("words")] + [t for t in tg if t.get("words")]
    for t in order:
        rx, also = re.compile(t["rx"], re.I), t.get("also") and re.compile(t["also"], re.I)
        near = [re.compile(x, re.I) for x in (t.get("file"), t.get("key") and lit(t["key"])) if x]
        for p, x in sorted((p, x) for x, p in flags.items() if rx.search(x)):
            if t.get("shared"):
                doubt = doubt or ("shared", p, x, "a finding names the file, not the setting")
            elif t.get("weak"):
                doubt = doubt or ("weak", p, x, "a finding has the name, but it is a common word")
            elif also and not also.search(x) or aspect and not aspect.search(x):
                if ctype == "user.weak_password":   # an audit that says something else about the account has not said its password is weak
                    continue
                doubt = doubt or ("role", p, x, "a finding names it, but about something else")
            else:
                return "flagged", p, x, ""
        for x in lines:
            if shown or t.get("shared") or not rx.search(x):
                continue
            if t.get("weak") or also and not also.search(x):
                doubt = doubt or ("weak", None, x, "named, but not clearly in this role")
            elif aspect and ctype != "user.unauthorized" and not aspect.search(x):   # an account that is listed is shown; its password or rights are not, by the name alone
                if ctype != "user.weak_password" and (re.search(r"passw|hash", x, re.I) or "password" not in ctype):
                    doubt = doubt or ("role", None, x, "the account is there, nothing clear about this")
            elif len(re.sub(r"\\.|\W", "", t["rx"])) < 12 and len(re.sub(r"\(\?.*?\)", "", t["rx"])) < 6 and near and not any(n.search(x) for n in near):
                doubt = doubt or ("weak", None, x, "a short setting name is there, without its file or key")   # 'deny', 'nx'
            else:
                shown = ("shown", None, x, doubt[3] if doubt else "")
    if shown:
        return shown
    exact = any(not t.get("weak") and not t.get("shared") for t in order)
    if doubt and not (doubt[0] == "shared" and exact):
        return ("unsure",) + doubt[1:]
    if not exact:
        return "unsure", None, "", "the target is too common a word to search for"
    # Nowhere by name. A line that shares most of the title's own words may still be about it, worded differently.
    words = {w for w in re.findall(r"[a-z]{4,}", title.lower()) if w not in COMMONWORDS}
    if len(words) >= 2 and not ACCOUNT.search(ctype):
        for x, p in sorted(flags.items(), key=lambda k: k[1]):
            n = sum(w in x.lower() for w in words)
            if n >= 2 and n * 2 > len(words):
                return "unsure", p, x, "a finding uses the same words, without the name"
    return "notShown", None, "", doubt[3] if doubt else ""


PORTS = {"21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "69": "tftp", "79": "finger", "111": "sunrpc", "139": "netbios-ssn", "513": "login", "514": "shell", "2049": "nfsd?", "3306": "mysql", "5900": "rfb|vnc", "6667": "ircd?"}
ROWX = re.compile(r'<tr><td>([^<]*)<br><small>([^<]*)</small><br>(.*?)</td><td class="[^"]*">([^<]*)</td><td>(-?\d+)</td><td>(-?\d+)</td><td>(.*?)</td><td>(.*?)</td>', re.S)


class NoCoverage(Exception):
    pass


def deep_file(d):
    return "recon.txt" if os.path.exists(os.path.join(d, "recon.txt")) else "audit.txt"


def coverage(d, plan, secs):
    deep, dbg = deep_file(d), read(os.path.join(d, "debug.html"))
    audit = read(os.path.join(d, deep))
    if not dbg or "<tr>" not in dbg:
        raise NoCoverage("no debug view in the round folder (a held-out round, or the misses were not recorded)")
    if not audit or not audit.strip():
        raise NoCoverage("no audit text in the round folder")
    win = deep == "audit.txt"
    flags, lines = findings(audit, win), [x for x in audit.split("\n") if x.strip()]
    # The rest of paste 1's read-only output: the forensics report, and on Linux and FreeBSD run-all.sh --audit.
    other = [x for f in (("report.txt",) if win else ("audit.txt", "report.txt")) for x in (read(os.path.join(d, f)) or "").split("\n") if x.strip()]
    checks = []
    for cid, ctype, title, state, pts, worth, _ev, fix in ROWX.findall(dbg):
        pts, worth, cid = int(pts), int(worth), html.unescape(cid)
        if worth < 0 or pts < 0 or ctype == "group" or "deduped" in state:
            continue
        missed = pts < worth if worth else not state.startswith("pass")
        c = dict(id=cid, type=ctype, title=html.unescape(title), category=misses.category(ctype, secs), missed=missed)
        if NOT_AUDIT.search(ctype):
            c["result"] = "notApplicable"
        else:
            tg = targets(ctype, plan.get(cid, []), title, fix)
            c["result"], c["priority"], line, why = judge(ctype, tg, flags, lines, html.unescape(title))
            c["line"], c["why"], c["target"] = line.strip()[:300], why, [t["rx"] for t in tg]
            if c["result"] == "notShown" and other:
                c["elsewhere"] = judge(ctype, tg, {}, other)[0] == "shown"
        checks.append(c)
    return dict(audit=deep, planned=bool(plan), checks=checks)


def summary(det):
    """Counts only: {missed|fixed: {category: {flagged, shown, notShown, unsure}}}, the flagged ones' priorities, and how many
    of the not shown ones another part of paste 1 did show."""
    s = dict(missed={}, fixed={}, flaggedP={}, elsewhere=0)
    for c in det["checks"]:
        r = c.get("settled") or c["result"]
        if r not in RESULTS:
            continue
        s["missed" if c["missed"] else "fixed"].setdefault(c["category"], dict.fromkeys(RESULTS, 0))[r] += 1
        if r == "flagged" and c.get("priority"):
            k = f"P{c['priority']}"
            s["flaggedP"][k] = s["flaggedP"].get(k, 0) + 1
        s["elsewhere"] += r == "notShown" and bool(c.get("elsewhere"))
    return s


def save(path, text):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)))
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def keep_settled(det, path):
    """Answers settled by hand survive a second run."""
    old = {c["id"]: c for c in (json.loads(read(path) or "null") or {}).get("checks", []) if c.get("settled")}
    for c in det["checks"]:
        if c["id"] in old:
            c.update({k: old[c["id"]][k] for k in ("settled", "priority") if k in old[c["id"]]})
    return det


def run_plan(exe, yaml, seed):
    if not (exe and yaml and os.path.isfile(yaml)):
        return {}
    try:
        r = subprocess.run([exe, "plan", yaml] + (["--seed", str(seed)] if seed is not None else []), capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return {}
    return read_plan(r.stdout) if r.returncode == 0 else {}


def scenario_file(folder, scenario):
    s = os.path.basename(str(scenario or ""))
    p = os.path.join(folder or "", s if s.endswith(".yaml") else s + ".yaml")
    return p if folder and s and os.path.isfile(p) else None


def detail_of(d):
    p = os.path.join(d, "audit-coverage.json")
    t = read(p)
    if not t:
        sys.exit(f"no audit-coverage.json in {d}: run `audit.py coverage` first")
    return p, json.loads(t)


def backfill(a):
    rows = misses.load([a.results])
    misses.classify(rows)
    secs, out, n = misses.sections([a.results], a.types), [], collections.Counter()
    detail = os.path.splitext(a.out)[0] + ".detail"
    for r in rows:
        if a.since and r["_ts"].date() < a.since or not r.get("dir"):
            continue
        name = re.split(r"[\\/]", r["dir"])[-1]
        d = next((x for x in ([os.path.join(a.rounds, name)] if a.rounds else []) + [r["dir"]] if os.path.isdir(x)), None)
        if not d:
            n["no round folder"] += 1
            continue
        deep = deep_file(d)
        script = next((read(p) for p in glob.glob(os.path.join(d, "audit-script.*"))), None)
        commit = r.get("toolkitCommit") or str(r.get("scriptsCommit") or "").split("@")[-1]
        if not script and a.toolkit and re.fullmatch(r"[0-9a-f]{7,40}", commit):
            rel = {"windows": "windows/Full-Audit.ps1", "freebsd": "freebsd/full-audit.sh"}.get(misses.platform(r), "recon.sh")
            g = subprocess.run(["git", "-C", a.toolkit, "show", f"{commit}:{rel}"], capture_output=True)
            script = g.stdout.decode("utf-8-sig", "replace").replace("\r\n", "\n") if g.returncode == 0 else None
        e = dict(dir=r["dir"], ts=r["ts"], audit=verify(script, read(os.path.join(d, deep)), read(os.path.join(d, deep.replace(".txt", ".out")))))
        if not script:
            e["audit"]["complete"] = None   # not known, rather than not complete
            n["audit script of that commit not found"] += 1
        if r["_held"]:
            n["held-out, so no check was looked at"] += 1
        else:
            try:
                p = os.path.join(detail, name + ".json")
                det = keep_settled(coverage(d, run_plan(a.bluefire, scenario_file(a.scenarios, r.get("scenario")), r.get("seed")), secs), p)
                os.makedirs(detail, exist_ok=True)
                save(p, json.dumps(det, indent=1))
                e["auditCoverage"] = summary(det)
                n["without the scenario's plan, so matched on titles and fix texts only"] += not det["planned"]
            except NoCoverage as x:
                n[str(x)] += 1
        out.append(e)
    save(a.out, "".join(json.dumps(e) + "\n" for e in out))
    print(f"{len(out)} round(s) written to {a.out}, {sum(e['audit']['complete'] is True for e in out)} with a complete deep audit; per-check detail (answers) in {detail}")
    for k, v in n.items():
        if v:
            print(f"  {v} round(s): {k}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    x = sp.add_parser("verify"); x.add_argument("--script", required=True); x.add_argument("--audit", required=True); x.add_argument("--out"); x.add_argument("--sec", type=int)
    x = sp.add_parser("coverage"); x.add_argument("dir"); x.add_argument("--plan"); x.add_argument("--scenario"); x.add_argument("--seed", type=int); x.add_argument("--bluefire"); x.add_argument("--types")
    x = sp.add_parser("settle"); x.add_argument("dir"); x.add_argument("id"); x.add_argument("result", choices=["flagged", "shown", "not-shown", "not-applicable"]); x.add_argument("priority", nargs="?", choices=["P1", "P2", "P3"])
    x = sp.add_parser("show"); x.add_argument("dir")
    x = sp.add_parser("backfill"); x.add_argument("results"); x.add_argument("--out", required=True); x.add_argument("--rounds"); x.add_argument("--scenarios"); x.add_argument("--bluefire"); x.add_argument("--toolkit")
    x.add_argument("--since", type=dt.date.fromisoformat); x.add_argument("--types")
    a = ap.parse_args()
    if a.cmd in ("verify", "coverage"):   # inside a round: never hold it up
        faulthandler.dump_traceback_later(240, exit=True)
    if a.cmd == "verify":
        print(json.dumps(verify(read(a.script), read(a.audit), read(a.out) if a.out else None, a.sec)))
    elif a.cmd == "coverage":
        plan = read_plan(read(a.plan) or "") if a.plan else run_plan(a.bluefire, a.scenario, a.seed)
        p = os.path.join(a.dir, "audit-coverage.json")
        try:
            det = keep_settled(coverage(a.dir, plan, misses.sections([os.path.join(a.dir, "x")], a.types)), p)
        except NoCoverage as e:
            sys.exit(str(e))
        save(p, json.dumps(det, indent=1))
        print(json.dumps(summary(det)))
    elif a.cmd == "settle":
        p, det = detail_of(a.dir)
        hit = [c for c in det["checks"] if c["id"] == a.id]
        if not hit:
            sys.exit(f"no check {a.id} in that round")
        hit[0]["settled"] = {"not-shown": "notShown", "not-applicable": "notApplicable"}.get(a.result, a.result)
        if a.priority:
            hit[0]["priority"] = int(a.priority[1])
        save(p, json.dumps(det, indent=1))
        print(json.dumps(summary(det)))
    elif a.cmd == "show":
        _, det = detail_of(a.dir)
        rank = {k: i for i, k in enumerate(("notShown", "unsure", "shown", "flagged"))}
        for c in sorted(det["checks"], key=lambda c: (not c["missed"], rank.get(c.get("settled") or c["result"], 9))):
            r = c.get("settled") or c["result"]
            print(f"{'MISSED' if c['missed'] else 'fixed':<7}{r + (' P%d' % c['priority'] if c.get('priority') else ''):<14}{c['category']:<18}{c['id']}: {c['title']}")
            if r == "unsure":
                print(f"{'':21}{c.get('why') or ''}: {c.get('line') or ''}".rstrip(": "))
    else:
        backfill(a)


if __name__ == "__main__":
    main()
