# Start here: taking over the Bluefire practice pipeline

Written 2026-12-16 for any AI agent or person taking over from the Claude-based setup. Read this page, then
[AGENTS.md](../AGENTS.md) (rules) and [lab/proxmox/RUNBOOK.md](../lab/proxmox/RUNBOOK.md) (how a round is run).
Nothing here is secret; do not add IPs, host names, tokens or passwords.

## What the work is

Two public repos, one loop. **bluefire** (this repo) builds scored practice images from scenarios. **cp-linux-hardening**
(the toolkit: Linux, FreeBSD and Windows hardening scripts, owner `IRIT-able`, work done on the `8866CJ` fork) is
what is being tested. Hosts build a VM from a scenario on a Proxmox cluster, write a config from the README and
forensics report alone, run the toolkit, read Bluefire's score, then fix the toolkit where it missed a check or broke
something. The goal is a toolkit that scores close to 100% on images it has never seen.

## Current state (2026-12-16)

| Item | State |
|---|---|
| bluefire `main` (at `8643ac0`) | engine (with the answer-review page: answers only after the round is ended), 29 scenarios (6 Linux/FreeBSD, 23 Windows), 121 check kinds, Windows/Linux/FreeBSD hosts, Proxmox pipeline for Windows and Linux/FreeBSD pools, builder UI, scoreboard. See [CHANGELOG.md](../CHANGELOG.md) |
| Blind scenarios: private repo `8866CJ/bluefire-blind` (branches `blind-1` at `b88830f`, `blind-2` at `8f72a7a` on top of `blind-1`, five more unplayed scenarios; removed from the public `IRIT-able/bluefire` on 2026-12-16) | five scenarios written for blind testing: `winserver2022-harbour-hard`, `windows11-vellum-hard`, `debian12-larkspur-hard`, `mint21-ledger-hard`, `freebsd15-skyline-hard`, plus the engine support they need (extended-attribute store, DCSync right, GPO version bump). **Do not read their yaml if you will play them.** |
| Merged 2026-12-16 | PR #8 (Defender cmdlet retries, BITS quote escaping) and PR #9 (`RUNBOOK-WINDOWS-HOST.md` and `lab/proxmox/tools/`). The Linux host's `RUNBOOK-LINUX-HOST.md` is still to be written |
| bluefire PR #10 (this docs work) | AGENTS.md, CHANGELOG.md, RUNBOOK.md, this file, doc fixes |
| toolkit `main` | Linux scripts, `freebsd/` scripts, `recon.sh`, `forensics-answer.py` |
| toolkit `windows` (at `0617df6`) | `main` as of an older point plus `windows/` (PowerShell: CP-Run, CP-Extras, Full-Audit, Forensics-Report, Hunt), now including PR #11. It does **not** yet contain the newest Linux and FreeBSD work on `main` |
| toolkit PR #11 (merged into `windows`, 2026-12-16) | newest Windows fixes: Group Policy files (local and domain), DCSync rights, Default and logon profiles, COM-handler tasks, Mozilla and LibreOffice prefs, more forensics evidence |
| Open decision | whether `windows` is merged into `main` (the merger, Ian, decides). Until then the two branches get separate PRs with matching AGENTS.md and CHANGELOG |

## Blind-test results so far

Scores come from each host's `lab/proxmox/results.ndjson` (git-ignored; the coordinator holds the combined copy).

**blind-1** (first pass, then replays after each general toolkit fix):

| Scenario | Blind first pass -> replays |
|---|---|
| `winserver2022-harbour-hard` | 146/213 -> 213/213 |
| `windows11-vellum-hard` | 116/206 -> 206/206 |
| `debian12-larkspur-hard` | 53/190 -> 183 -> 190/190 |
| `freebsd15-skyline-hard` | 0/152 -> 48 -> 114 -> 139 -> 152/152 (two scenario checks that matched stock lines were fixed by the author in `b88830f`) |
| `mint21-ledger-hard` | blind pass still running when this was written |

The blind first passes were the real measure. Every miss led to a general toolkit fix, not a scenario-specific one. The
replays prove the fixes; do not quote them as blind scores.

**Earlier practice rounds** (2026-12-10, Windows Server 2022, config written from README and report only):
`winserver2022-web-hard` 212/212, `files-hard` 218/218, `print-hard` 215/223 (Point and Print restriction and CCleaner,
fixed in the toolkit afterwards), `office-hard` 219/219, `clinic-hard` 215/220. Later rounds on other Windows
scenarios were mostly 100% after toolkit fixes (many were replays, not first passes).

**blind-2:** not played yet.

## What to do next

The pipeline is paused until the move to the Grok-based VM. After the switch, in this order:

1. **Play blind-2.** It lives in the private repo `8866CJ/bluefire-blind` (branch `blind-2`, `2be6d48`, on top of
   `blind-1`, with `main` merged in). Hosts reach it only through a build step with read access: Colby or Ian adds a read-only deploy key for
   the new VM to that repo; there is no other copy on GitHub. Its yaml was public on `IRIT-able/bluefire` for about a
   day before the move, so it is blind by discipline only; write `blind-3` fresh in the private repo. It has the review page, and its key
   goldens are hash files. Scenarios:
   `winserver2022-moorland-hard`, `windows11-saltmarsh-hard`, `debian12-tannery-hard`, `mint21-orchard-hard`,
   `freebsd15-lantern-hard`. **Not played yet.** Play them blind: never open their yaml, their goldens
   (`internal/docs/testdata/<id>.*`), the coach key or the git diff before the first pass is scored, and never put their
   check details in any doc. Report first-pass and replay scores separately (RUNBOOK section 6).
2. **Finish the Windows regression sweep** with toolkit commit `0617df6`: replay every Windows scenario (23 now) with that
   toolkit, three VMs at a time (2 Server/1 Win11, then 2 Win11/1 Server), `note: regression sweep` in `results.ndjson`.
   Anything below 100% is a toolkit bug (fix, replay) or a scenario bug (report to the author). Do the Linux/FreeBSD sweep
   after, one VM per distro.
3. **Review and merge the independent test-suite PRs** from the `indep-tests` session.
4. **Ian's decision: merge `windows` into `main`?** Options: merge `windows` into `main` (one history, `windows/` beside
   `freebsd/`), or keep two branches and merge `main` into `windows` regularly. Whichever is chosen, update the toolkit's
   AGENTS.md and `pve.ps1` (`$CpZip`/`$CpDir` name a fork branch of the toolkit).
5. **Host runbooks:** `lab/proxmox/RUNBOOK-WINDOWS-HOST.md` (with `lab/proxmox/tools/`) is merged;
   `lab/proxmox/RUNBOOK-LINUX-HOST.md` comes through its own PR from the Linux host. Read both next to the main RUNBOOK.
6. **Blind branches stay in the private repo.** Never merge `blind-*` into the public `main`. Whether played `blind-1`
   scenarios later come to the public repo as regression scenarios is the merger's call.
7. **Point the rounds at the right toolkit branch.** `pve.ps1` now reads `BF_CPREPO` (local checkout, for the commit id)
   and `BF_CPZIP` (the branch zip the Windows guests download). After the switch set `BF_CPZIP` to the branch the rounds
   should test, e.g. `https://github.com/IRIT-able/cp-linux-hardening/archive/refs/heads/windows.zip`. The Linux pool uses
   `main` or `cpBranch` in `pve.json`.
   **Pipeline hardening (small PRs):** stop tracking `lab/proxmox/pve.json` (`git rm --cached`, after each host has its
   own copy); rotate the API token (it was once pasted in a chat).
8. **Open TODO items** in [TODO.md](../TODO.md): lived-in images, more Windows policy and rights checks, AD and IIS depth,
   more forensics question types.

## Where things live

| Need | Go to |
|---|---|
| Rules, build and test commands, do-not-commit list | [AGENTS.md](../AGENTS.md) |
| Run a round, setup, blind protocol, patch flow, failure playbooks | [lab/proxmox/RUNBOOK.md](../lab/proxmox/RUNBOOK.md) |
| Why something changed | [CHANGELOG.md](../CHANGELOG.md), then `git log` |
| Write a check | [NEW_CHECK.md](NEW_CHECK.md); the generated catalog is [CHECKS.md](CHECKS.md) |
| Write a scenario | [CONTRIBUTING.md](../CONTRIBUTING.md), [DESIGN.md](DESIGN.md) |
| Toolkit side: turn a README into a config | in the toolkit repo: `windows/CONFIG-FROM-README.md` and `docs/config-from-readme-linux.md` |
| Credentials | environment variables on each host and `lab/practice-vms.json` (never in git); ask the coordinator |

## First hour checklist

1. Clone both repos; run `make test` in bluefire and the toolkit's tests (AGENTS.md of each). The Windows test `windows/tests/Test-AuditPreview.ps1` must run in Windows PowerShell 5.1 on Windows; it stalls under `pwsh` on Linux.
2. Read the RUNBOOK; set the environment variables; run `Get-PveInfo` to prove the token works.
3. Ask the coordinator for the current `results.ndjson` and the state of `blind-1` and the docs PRs (bluefire #10, toolkit #12 and #13).
4. Pick one practice VM, play one round start to finish, send the patch for anything you fix.
