#!/usr/bin/env python3
"""Types the player's forensics answers into the Forensics Question files, after forensics-answer.py had its turn.

  fq-fill.py '<base64 of {"1": "answer", "4": ["first", "second"]}>' [folder]

The keys are question numbers; a list goes in as one ANSWER line each. A given answer replaces what the script wrote.
Questions not named are left alone. The example above the ruler is never touched. Prints one line per question, without
the answer: "[fq] <number> script|player|changed|same|blank".  script: only the script answered; player: it was blank;
changed: the player corrected the script; same: both agree; blank: nobody answered.
"""
import base64, glob, json, os, re, sys

BLANK = re.compile(r"^\s*ANSWER:\s*(<.*>)?\s*$", re.I)


def main():
    given = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8-sig") or "{}")
    if not isinstance(given, dict):
        sys.exit("[fq] the answers must be an object: {\"1\": \"answer\"}")
    ans = {}
    for k, v in given.items():
        v = [re.sub(r"\s*[\r\n]+\s*", " ", str(x)).strip() for x in (v if isinstance(v, list) else [v]) if x is not None]
        if any(v):
            ans[str(k).strip().lstrip("Qq")] = [x for x in v if x]
    folder = sys.argv[2] if len(sys.argv) > 2 else os.path.expanduser("~/Desktop")
    files = {}
    for f in glob.glob(os.path.join(folder, "Forensics Question*.txt")):
        m = re.search(r"(\d+)\D*\.txt$", f)
        if m:
            files[str(int(m.group(1)))] = f
    for n in sorted(files, key=int):
        with open(files[n], newline="", encoding="utf-8", errors="surrogateescape") as fh:
            raw = fh.read()
        nl = "\r\n" if "\r\n" in raw else "\n"
        lines = raw.splitlines()
        ruler = max((i for i, l in enumerate(lines) if re.fullmatch(r"\s*={20,}\s*", l)), default=-1)
        at = [i for i, l in enumerate(lines) if i > ruler and l.strip().upper().startswith("ANSWER:")]
        have = [lines[i].strip()[7:].strip() for i in at if not BLANK.match(lines[i])]
        want = ans.pop(n, None)
        if not want:
            print(f"[fq] {n} {'script' if have else 'blank'}")
            continue
        if have == want:
            print(f"[fq] {n} same")
            continue
        first = at[0] if at else len(lines)
        new = [l for i, l in enumerate(lines) if i < first and i not in at] + [f"ANSWER: {a}" for a in want] + \
              [l for i, l in enumerate(lines) if i > first and i not in at]
        with open(files[n], "w", newline="", encoding="utf-8", errors="surrogateescape") as fh:   # in place: owner and mode stay
            fh.write(nl.join(new) + nl)
        print(f"[fq] {n} {'changed' if have else 'player'}")
    for n in ans:
        print(f"[fq] WARNING: an answer was given for question {n}, but there is no such file")


main()
