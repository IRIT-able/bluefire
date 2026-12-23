#!/usr/bin/env python3
"""Where the hardening scripts lose points: missed checks grouped by type, first passes only.

  python3 lab/proxmox/tools/misses.py                       this host's results.ndjson
  python3 lab/proxmox/tools/misses.py A.ndjson B.ndjson     several hosts together (e.g. the backup folder on the PC)
  python3 lab/proxmox/tools/misses.py --platform linux --by week --since 2026-12-01
  python3 lab/proxmox/tools/misses.py --json                the same numbers for another program

Also shows what the deep read-only audit saw of the scored checks (tools/audit.py): per platform, over time, and the categories it is
blind to. Rounds whose deep audit did not finish are named and left out of all the numbers (--include-incomplete counts them).
Rows from before the audit was recorded: tools/audit.py backfill, then --backfill FILE (audit-backfill.ndjson beside the results is found by itself).

Prints categories, counts and points only: never a check id, a title, an account or an answer. Held-out rounds
show their totals and nothing else. Replays are left out (--kind replay shows them instead).
Needs only Python 3; reads files, changes nothing.
"""
import argparse, collections, datetime as dt, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKS_MD = os.path.join(HERE, "..", "..", "..", "docs", "CHECKS.md")
DEFAULT = os.path.join(HERE, "..", "results.ndjson")

# docs/CHECKS.md (generated from the engine) says which section a check type is in; its "Packages and malware" and
# "Files and permissions" sections are split further here.
SECTION = {"Accounts": "accounts", "Application security": "app settings", "Backdoors": "malware", "Desktop and system settings": "app settings",
           "Files and permissions": "files", "Forensics": "forensics", "Kernel and network": "firewall + kernel", "Password policy": "policies",
           "Service hardening": "service settings", "Services": "services"}
RULES = [  # first match wins, before the section
    (r"^(program|package)\.outdated|^apt\.|^win\.local_policy_updates$", "updates"),
    (r"^(program|package)\.", "software"),
    (r"^win\.(acl|share)$|^file\.|^suid\.", "files"),
    (r"^sudoers\.|^bsd\.doas_rule$", "accounts"),
    (r"^backdoor\.|^win\.(bits_job|ifeo_debugger|listener|lsa_package|ps_profile|renamed_tool|root_cert|run_key|scheduled_task|"
     r"service_backdoor|service_permissions|startup_file|unquoted_service_path|wmi_subscription)$", "malware"),
    (r"^win\.(uac|registry|smartscreen|blank_passwords)$", "policies"),
]
PREFIX = {"forensics": "forensics", "user": "accounts", "admin": "accounts", "guest": "accounts", "task": "accounts", "policy": "policies",
          "service": "services", "sysctl": "firewall + kernel", "firewall": "firewall + kernel"}   # a type CHECKS.md no longer lists
ROW = re.compile(r'<tr><td>([^<]*)<br><small>([^<]*)</small><br>(.*?)</td><td class="[^"]*">([^<]*)</td><td>(-?\d+)</td><td>(-?\d+)</td>')


def read_catalog(text):
    out, sec = {}, None
    for line in text.splitlines():
        if line.startswith("## "):
            sec = line[3:].strip()
        elif line.startswith("### `"):
            out[line.split("`")[1]] = sec
    return out


def sections(files, extra=None):
    """type -> section. The public catalog, plus the catalog of the engine the rounds are really built with, which can have
    newer types: --types FILE, a types.md beside the results (the backup has one), or the blind tree's own bluefire."""
    out = {}
    for f in [CHECKS_MD] + ([extra] if extra else [os.path.join(os.path.dirname(os.path.abspath(x)), "types.md") for x in files]):
        try:
            out.update(read_catalog(open(f, encoding="utf-8-sig").read()))
        except OSError:
            if f == extra:
                raise SystemExit(f"cannot read {f}")
    exe = os.path.expanduser("~/bf-round/dist/linux/bluefire")
    if not extra and os.access(exe, os.X_OK) and sys.platform == "linux":
        try:
            out.update(read_catalog(subprocess.run([exe, "types", "--markdown"], capture_output=True, text=True, timeout=30).stdout))
        except (OSError, subprocess.SubprocessError):
            pass
    return out


def category(ctype, secs):
    for rx, cat in RULES:
        if re.search(rx, ctype):
            return cat
    return SECTION.get(secs.get(ctype)) or PREFIX.get(ctype.split(".")[0], "other")


def types_from_debug(html):
    """The same counts pve.ps1's Get-PveCheckTypes puts in the row, for rows written before it existed."""
    out = {}
    for _id, ctype, _title, state, pts, worth in ROW.findall(html):
        pts, worth = int(pts), int(worth)
        e = out.setdefault(ctype, dict(checks=0, missed=0, lost=0, max=0, penalty=0, parts=0, partsMissed=0))
        if pts < 0:
            e["penalty"] += pts
        elif "deduped" in state or worth < 0:
            pass
        elif worth:
            e["checks"] += 1
            e["max"] += worth
            if pts < worth:
                e["missed"] += 1
                e["lost"] += worth - pts
        else:
            e["parts"] += 1
            e["partsMissed"] += state != "pass"
    return out


def by_category(types, secs):
    """Category totals of one round. A group's points are shared out over its parts (the parts that were missed lose them),
    so a missed group counts for what was in it."""
    cat = collections.defaultdict(lambda: dict(checks=0, missed=0, lost=0.0, max=0.0, penalty=0))
    grp = types.get("group") or {}
    parts = sum(t.get("parts", 0) for t in types.values())
    missed = sum(t.get("partsMissed", 0) for t in types.values())
    for name, t in types.items():
        if name == "group" and parts:
            if not missed and grp.get("lost"):
                cat["other"]["lost"] += grp["lost"]
            continue
        c = cat[category(name, secs)]
        c["checks"] += t["checks"] + t.get("parts", 0)
        c["missed"] += t["missed"] + t.get("partsMissed", 0)
        c["max"] += t["max"] + (grp.get("max", 0) * t.get("parts", 0) / parts if parts else 0)
        c["lost"] += t["lost"] + (grp.get("lost", 0) * t.get("partsMissed", 0) / missed if missed else 0)
        c["penalty"] += t["penalty"]
    return cat


def platform(row):
    s = f"{row.get('os') or ''} {row.get('scenario') or ''}".lower()
    return "freebsd" if "freebsd" in s else "windows" if re.search(r"\bws20|win", s) else "linux"


def load(files):
    rows, bad = [], 0
    for f in files:
        with open(f, encoding="utf-8-sig") as fh:
            for line in fh:
                if line.strip():
                    try:
                        r = json.loads(line)
                        r["_file"], r["_ts"] = f, dt.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", r["ts"]).replace("Z", "+00:00"))
                        if r["_ts"].tzinfo is None:
                            r["_ts"] = r["_ts"].astimezone()
                        rows.append(r)
                    except (ValueError, KeyError, TypeError):
                        bad += 1
    if bad:
        print(f"note: {bad} unreadable line(s) skipped", file=sys.stderr)
    rows = [r for r in rows if isinstance(r.get("max"), (int, float)) and r["max"] > 0 and not r.get("void") and not r.get("buildFailed") and not r.get("invalid") and r.get("host") != "other"]
    rows.sort(key=lambda r: r["_ts"])
    last = {}   # a round collected twice (same folder) counts once: the last line wins
    for i, r in enumerate(rows):
        last[r.get("dir") or i] = r
    return sorted(last.values(), key=lambda r: r["_ts"])


def held_out(row):
    return bool(row.get("heldOut")) or bool(re.search(r"held.?out", str(row.get("note") or ""), re.I))


def classify(rows):
    """roundKind if the pipeline wrote it; else the hand-made firstPass/replay marks, the note, and the order."""
    seen = set()
    for r in rows:
        note, key = str(r.get("note") or "").lower(), r.get("scenario")
        if r.get("roundKind"):
            kind = "replay" if r["roundKind"] == "replay" else "first"
        elif r.get("replay") is True or r.get("sweep") is True or r.get("firstPass") is False:
            kind = "replay"
        elif r.get("firstPass") is True:
            kind = "first"
        elif re.search(r"first[- ]pass", note) and key not in seen:
            kind = "first"
        elif "replay" in note or "sweep" in note:
            kind = "replay"
        else:
            kind = "replay" if key in seen else "first"
            r["_guess"] = True
        seen.add(key)
        r["_kind"], r["_held"] = kind, held_out(r)


def types_of(row, rounds):
    if isinstance(row.get("checkTypes"), dict) and row["checkTypes"]:
        return row["checkTypes"]
    d = row.get("dir")
    if d:
        name = re.split(r"[\\/]", d)[-1]
        for base in [d] + [os.path.join(x, name) for x in rounds]:
            try:
                t = types_from_debug(open(os.path.join(base, "debug.html"), encoding="utf-8-sig", errors="replace").read())
                if t:
                    return t
            except OSError:
                pass
    return None


def audit_of(row, extra):
    """(audit record, coverage counts) of a round: its own fields, the backfill file, and answers settled later in the round folder."""
    e = extra.get(row.get("dir")) or {}
    aud, cov = row.get("audit") or e.get("audit"), row.get("auditCoverage") or e.get("auditCoverage")
    if row.get("auditCoverage") and row.get("dir"):
        try:
            import audit
            cov = audit.summary(json.loads(audit.read(os.path.join(row["dir"], "audit-coverage.json"))))
        except (TypeError, ValueError, KeyError):
            pass   # the folder is on another machine: the counts taken when it was scored
    return aud if isinstance(aud, dict) else None, None if row.get("_held") else cov


SEEN = ("flagged", "shown", "notShown", "unsure")


def add_cov(total, cov):
    """total[category] += counts, missed and fixed checks together; the missed ones apart in the 'm*' fields."""
    for part in ("missed", "fixed"):
        for cat, v in (cov.get(part) or {}).items():
            t = total.setdefault(cat, dict.fromkeys(SEEN + tuple("m" + k for k in SEEN), 0))
            for k in SEEN:
                t[k] += v.get(k, 0)
                if part == "missed":
                    t["m" + k] += v.get(k, 0)


def cov_sum(total):
    t = {k: sum(v[k] for v in total.values()) for k in SEEN + tuple("m" + k for k in SEEN)}
    clear = t["flagged"] + t["shown"] + t["notShown"]
    t["checks"] = clear + t["unsure"]
    t["flaggedPct"] = round(100 * t["flagged"] / clear, 1) if clear else 0.0
    t["seenPct"] = round(100 * (t["flagged"] + t["shown"]) / clear, 1) if clear else 0.0
    return t


def period(ts, by):
    return ts.strftime({"day": "%Y-%m-%d", "month": "%Y-%m"}.get(by, "")) if by != "week" else "%d-W%02d" % ts.isocalendar()[:2]


def merge(total, part):
    for k, v in part.items():
        for f, n in v.items():
            total[k][f] += n


def new_total():
    return collections.defaultdict(lambda: dict(checks=0, missed=0, lost=0.0, max=0.0, penalty=0))


def rows_out(total):
    allpts = sum(v["lost"] - v["penalty"] for v in total.values()) or 1
    out = [dict(category=k, checks=v["checks"], missed=v["missed"], lost=round(v["lost"], 1), penalty=v["penalty"], possible=round(v["max"], 1),
                missRate=round(100 * v["missed"] / v["checks"], 1) if v["checks"] else 0.0, share=round(100 * (v["lost"] - v["penalty"]) / allpts, 1)) for k, v in total.items()]
    return sorted(out, key=lambda r: (-(r["lost"] - r["penalty"]), r["category"]))


def show(title, total):
    data = [r for r in rows_out(total) if r["checks"] or r["lost"] or r["penalty"]]
    print(f"\n{title}")
    print(f"  {'category':<18}{'missed':>12}{'miss rate':>11}{'pts lost':>10}{'penalties':>11}{'share of loss':>15}")
    for r in data:
        print(f"  {r['category']:<18}{str(r['missed']) + '/' + str(r['checks']):>12}{r['missRate']:>10.1f}%{r['lost']:>10.1f}{r['penalty']:>11}{r['share']:>14.1f}%  {'#' * round(r['share'] / 4)}")


def show_audit(covs, covtimes, known, partial, failed, by, rounds):
    print("\nWhat the deep read-only audit saw of the scored checks (README tasks and required things left out)")
    if not covs:
        print("  nothing recorded yet (older rounds: tools/audit.py backfill)")
        return
    print(f"  {len(known) - len(partial)} of {len(known)} round(s) checked had a complete audit" + (f"; sections that reported a failure: {', '.join(f'{k} ({v}x)' for k, v in failed.most_common(8))}" if failed else ""))
    print(f"  {'platform':<10}{by:<12}{'rounds':>7}{'checks':>8}{'flagged':>9}{'shown':>7}{'not shown':>11}{'unsure':>8}{'flagged %':>11}{'seen %':>8}")
    for p, ts in sorted(covtimes.items()):
        for t, v in sorted(ts.items()):
            c = cov_sum(v["cats"])
            print(f"  {p:<10}{t:<12}{v['rounds']:>7}{c['checks']:>8}{c['flagged']:>9}{c['shown']:>7}{c['notShown']:>11}{c['unsure']:>8}{c['flaggedPct']:>10.1f}%{c['seenPct']:>7.1f}%")
    print("  flagged = a finding names it, shown = in the text without a finding; the % leave out 'unsure'")
    for p, cats in sorted(covs.items()):
        m = cov_sum(cats)
        if m["mflagged"] + m["mshown"] + m["mnotShown"] + m["munsure"]:
            print(f"  {p}, missed checks only: {m['mflagged']} flagged, {m['mshown']} shown but not flagged, {m['mnotShown']} not shown, {m['munsure']} unsure")
        blind = sorted(((v["notShown"], v["flagged"] + v["shown"] + v["notShown"], c) for c, v in cats.items() if v["notShown"]), key=lambda x: (-x[0] / x[1], -x[0]))
        if blind:
            print(f"  {p}, blind to (not shown/clear answers): " + ", ".join(f"{c} {n}/{d}" for n, d, c in blind))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", help="results.ndjson files (default: this checkout's)")
    ap.add_argument("--platform", choices=["windows", "linux", "freebsd"])
    ap.add_argument("--by", choices=["day", "week", "month"], default="week", help="the over-time table's step (default week)")
    ap.add_argument("--since", type=dt.date.fromisoformat, metavar="YYYY-MM-DD")
    ap.add_argument("--kind", choices=["first", "replay"], default="first")
    ap.add_argument("--rounds", action="append", default=[], metavar="DIR", help="folder(s) holding the round folders, for old rows whose own path is on another machine")
    ap.add_argument("--types", metavar="FILE", help="output of `bluefire types --markdown` of the engine the rounds were built with")
    ap.add_argument("--backfill", action="append", default=[], metavar="FILE", help="output of tools/audit.py backfill, for rows without audit fields")
    ap.add_argument("--include-incomplete", action="store_true", help="count rounds whose deep audit did not finish")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    files = a.files or [DEFAULT]
    missing = [f for f in files if not os.path.isfile(f)]
    if missing:
        ap.error("no such file: " + ", ".join(missing))
    rows = load(files)
    classify(rows)
    rows = [r for r in rows if (not a.platform or platform(r) == a.platform) and (not a.since or r["_ts"].date() >= a.since)]
    extra = {}
    for f in a.backfill + [os.path.join(os.path.dirname(os.path.abspath(x)), "audit-backfill.ndjson") for x in files]:
        if os.path.isfile(f):
            for line in open(f, encoding="utf-8"):
                try:
                    e = json.loads(line)
                    extra[e["dir"]] = e
                except (ValueError, KeyError, TypeError):
                    pass
        elif f in a.backfill:
            ap.error("no such file: " + f)
    for r in rows:
        r["_audit"], r["_cov"] = audit_of(r, extra)
    known = [r for r in rows if r["_kind"] == a.kind and r["_audit"] and r["_audit"].get("complete") is not None]
    partial = [r for r in known if not r["_audit"]["complete"]]
    if not a.include_incomplete:
        rows = [r for r in rows if r not in partial]
    held = [r for r in rows if r["_held"] and r["_kind"] == a.kind]
    use = [r for r in rows if not r["_held"] and r["_kind"] == a.kind]
    guessed = sum(bool(r.get("_guess")) for r in use)
    secs = sections(files, a.types)
    total, plats, times, notype = new_total(), {}, {}, 0
    covs, covtimes = {}, {}   # platform -> category -> counts; (platform, period) -> the same
    for r in use:
        p, t = platform(r), period(r["_ts"], a.by)
        tt = times.setdefault(t, dict(rounds=0, score=0, max=0, cats=new_total()))
        tt["rounds"] += 1; tt["score"] += r["score"]; tt["max"] += r["max"]
        pp = plats.setdefault(p, dict(rounds=0, score=0, max=0, cats=new_total()))
        pp["rounds"] += 1; pp["score"] += r["score"]; pp["max"] += r["max"]
        if r["_cov"]:
            add_cov(covs.setdefault(p, {}), r["_cov"])
            c = covtimes.setdefault(p, {}).setdefault(t, dict(rounds=0, cats={}))
            c["rounds"] += 1
            add_cov(c["cats"], r["_cov"])
        types = types_of(r, a.rounds)
        if types is None:
            notype += r["score"] < r["max"]
            continue
        c = by_category(types, secs)
        for x in (total, pp["cats"], tt["cats"]):
            merge(x, c)
    pct = lambda d: round(100 * d["score"] / d["max"], 1) if d["max"] else 0.0
    heldrows = [dict(when=r["_ts"].strftime("%Y-%m-%d"), platform=platform(r), score=r["score"], max=r["max"], pct=pct(r)) for r in held]
    failed = collections.Counter(s for r in known for s in r["_audit"].get("failed") or [])
    if a.json:
        aud = dict(checked=len(known), incomplete=len(partial), incompleteCounted=a.include_incomplete, unknown=sum(r["_kind"] == a.kind and r not in known for r in rows), failedSections=dict(failed),
                   platforms={p: dict(cov_sum(v), categories={c: dict(cov_sum({c: x})) for c, x in sorted(v.items())},
                                      overTime={t: dict(cov_sum(x["cats"]), rounds=x["rounds"]) for t, x in sorted(covtimes[p].items())}) for p, v in sorted(covs.items())})
        print(json.dumps(dict(audit=aud, kind=a.kind, rounds=len(use), withoutTypes=notype, categories=rows_out(total),
              platforms={k: dict(rounds=v["rounds"], pct=pct(v), categories=rows_out(v["cats"])) for k, v in sorted(plats.items())},
              overTime={k: dict(rounds=v["rounds"], pct=pct(v), categories=rows_out(v["cats"])) for k, v in sorted(times.items())}, heldOut=heldrows), indent=1))
        return
    label = "first passes" if a.kind == "first" else "replays"
    print(f"{len(use)} {label}, {sum(r['score'] for r in use)}/{sum(r['max'] for r in use)} points" + (f" ({guessed} of them old rows without a mark: the first time that scenario was scored)" if guessed else ""))
    unknown = [r for r in rows if r["_kind"] == a.kind and not (r["_audit"] and r["_audit"].get("complete") is not None)]
    if unknown and known:
        print(f"Note: for {len(unknown)} round(s) here it is not known whether the deep audit finished")
    if partial:
        pts = ", ".join(f"{r['score']}/{r['max']}" for r in partial)
        print(f"WARNING: {len(partial)} round(s) had a deep audit that did not finish ({pts}); " + ("they are counted here" if a.include_incomplete else "NOT counted here (--include-incomplete counts them)"))
    if not use and not held:
        print("nothing to show")
        return
    ranked = rows_out(total)
    if ranked and ranked[0]["lost"] - ranked[0]["penalty"] > 0:
        print(f"Biggest weakness: {ranked[0]['category']}, {ranked[0]['share']:.0f}% of the points lost")
    show(f"All platforms, {label}", total)
    if len(plats) > 1:
        for p, v in sorted(plats.items()):
            show(f"{p}: {v['rounds']} rounds, {pct(v)}%", v["cats"])
    top = [r["category"] for r in ranked[:5] if r["lost"] - r["penalty"] > 0]
    print(f"\nOver time (by {a.by}): points lost per round in the weakest categories")
    print(f"  {a.by:<12}{'rounds':>7}{'score':>8}  " + "".join(f"{c:>19}" for c in top))
    for t, v in sorted(times.items()):
        print(f"  {t:<12}{v['rounds']:>7}{pct(v):>7}%  " + "".join(f"{(v['cats'][c]['lost'] - v['cats'][c]['penalty']) / v['rounds']:>19.1f}" for c in top))
    show_audit(covs, covtimes, known, partial, failed, a.by, len(use))
    if held:
        print("\nHeld-out rounds (totals only)")
        for h in heldrows:
            print(f"  {h['when']}  {h['platform']:<8} {h['score']}/{h['max']}  {h['pct']}%")
    if notype:
        print(f"\nnote: {notype} round(s) lost points but have no recorded check types and no saved debug view; they count in the scores only (--rounds DIR says where round folders are)")


if __name__ == "__main__":
    main()
