# Practice pipeline runbook

One runbook for the whole practice pipeline, for any AI agent or human. It replaces `PVE.md`, `PVE-LINUX.md`
and `HANDOFF.md` (those are now short pointers to this file).

**What the pipeline does.** It builds practice VMs from Bluefire scenarios on a Proxmox cluster, plays a
"round" on each (a coach-style agent reads only the README and forensics report, writes a config, runs the
`cp-linux-hardening` toolkit), reads the score from Bluefire's own scoring engine, and logs it. The point is to
find what the toolkit misses or breaks, fix the toolkit, and prove the fix by replaying.

**Never write into this file or any doc:** IP addresses, host or node names, token ids, passwords, coach
passphrases, competition data. Name an environment variable or a file, never its value.

Contents: [1 Roles](#1-roles) · [2 Pools and caps](#2-pools-and-caps) · [3 Set up a fresh VM](#3-set-up-a-fresh-vm) ·
[4 The round loop](#4-the-round-loop) · [5 Scoring and logging](#5-scoring-and-logging) ·
[6 Blind-test protocol](#6-blind-test-protocol) · [7 Patch, PR and merge flow](#7-patch-pr-and-merge-flow) ·
[8 Add a scenario or a check](#8-add-a-scenario-or-a-check) · [9 Failure playbooks](#9-failure-playbooks) ·
[10 Windows host section](#10-windows-host-section) · [11 Linux host section](#11-linux-host-section) ·
[12 Command reference](#12-command-reference)

---

## 1. Roles

One agent can hold several roles, but the rules about who may see what (section 6) assume they are separate.

| Role | Does | Must not |
|---|---|---|
| **Coordinator** | Plans the work, assigns scenarios and seeds to hosts, receives patches, applies them (`git am --keep-cr`), tests, pushes to the fork, opens PRs, keeps `CHANGELOG.md` and the handoff doc current. Has GitHub credentials. | Play blind rounds on scenarios it wrote. |
| **Windows pipeline host** | On its own VM: builds and plays Windows Server 2022 and Windows 11 rounds in `colby-pool`; writes configs; commits toolkit fixes locally; sends patches. | Push to GitHub (no credentials). Touch `colby-linux`. |
| **Linux pipeline host** | Same for Debian 12, Mint 21.3 and FreeBSD 15.2 (and Ubuntu when assigned) in `colby-linux`. | Push to GitHub. Touch `colby-pool`. |
| **Scenario author** | Writes new scenarios (and the engine support they need) on a branch such as `blind-2`. | Play the scenarios it wrote. |
| **Merger** | Reviews and merges PRs into `IRIT-able/*`. Decides questions such as whether `windows` merges into `main`. | Merge its own unreviewed work silently. |

Hand-offs between roles are files plus git: a patch file with its sha256, a branch name, a results line. No role
depends on a chat feature or a particular AI product.

## 2. Pools and caps

| | Windows | Linux and FreeBSD |
|---|---|---|
| Proxmox pool | `colby-pool` | `colby-linux` |
| Script | `pve.ps1` | `pvel.ps1` (loads `pve.ps1`) |
| ISO / volume prefix | `bf-` | `bfl-` |
| VM size | 6 cores, 16 GB | 4 cores, 6 GB (`ostype l26`; FreeBSD uses `other`, counted as a Linux slot) |
| Running at once | 3 | 3 (so 6 in all: 3 Windows and 3 Linux) |
| Cores and memory, running VMs of both pools together | 30 cores, 66 GB (67584 MB) = 3 x 6 cores / 16 GB + 3 x 4 cores / 6 GB | same limit, shared |
| Template ids | in `pve.json` (`templates`) | in `pve.json` (`templates`) |
| Declared disk | 600 GB for both pools together: Windows 11 = 40 GB, Server = 32 GB per template and per clone | same limit, shared; 25 GB per template and per clone |

- Limits are enforced by a hookscript on the cluster (`colby-limits`) that the API token cannot read. `pve.json`
  mirrors them (`diskLimitGB`, `coreLimit`, `ramLimitGB`, `runningLimit`) so the scripts stop before the cluster does.
- Windows cycle: 2 Server + 1 Windows 11, then 2 Windows 11 + 1 Server. Linux: one VM per distro.
- Round length: `roundMinutes` in `pve.json` (150 when left out; 0 keeps each scenario's own `time_limit`). Every
  image is built with `time_limit` = `roundMinutes`, so changing it affects VMs built afterwards, not ones already built.
  The clock starts before the audit on Windows and Linux, so write the config and run paste 2 as soon as paste 1 is done.
  During a round each host step (forensics, audit, recon, the run, settling) waits only for what is left of the
  engine's clock. When the clock runs out the engine freezes the score, the host collects what the step wrote and goes
  straight to scoring: no CP-Run or run-all.sh after the time is up. `results.ndjson` records `timeLimit` and `timeUp`.
- A shut-down VM is not "running" but still counts against the declared-disk cap: `Remove-PveVm` each VM as soon as its round is logged.
- **Never touch anything outside these two pools.** Never delete a VM, ISO or volume you did not create.
  `Remove-PveVm <name>` deletes by practice-VM name; check the name first.
- The student password of every template and each VM's coach passphrase are secrets (section 3).

## 3. Set up a fresh VM

A pipeline host is any machine that can reach the cluster API. In practice both hosts are Linux controller VMs (the Windows host drives the Windows pool from a Linux VM; the table below lists what each pool needs). A Windows laptop also works for the Windows pool.

### 3.1 Tools

| Need | Windows host | Linux host |
|---|---|---|
| PowerShell 7 (`pwsh`) | required (the scripts relaunch themselves in 7 if started from 5.1) | required |
| git | required | required |
| Go (version in `go.mod`) | to build `dist/windows` | to build `dist/linux` (`make linux`) |
| `make` | optional: a controller may have none; run the `go build` lines from the Makefile instead (`CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -mod=vendor -trimpath -o dist/windows/ ./cmd/...`, same for `linux`) | optional, same |
| `xorriso`, `openssl`, `python3`, `tmux` | `xorriso` (builds the tools and scenario CDs on a Linux controller); `tmux` so long builds survive a dropped shell | `xorriso`, `openssl`, `python3` (remaster ISOs, password hashes; `pve-screen.py` also needs the `cryptography` module) |
| `gh` (GitHub CLI), GitHub push access | coordinator only; hosts have none | coordinator only |

Clone both repos side by side, for example `~/work/bluefire` and `~/work/cp-linux-hardening`, from the fork or
the upstream. Build the tools the VMs need: `make build` (Windows and Linux binaries, plus FreeBSD).

### 3.2 Environment variables

Set as user-level environment variables (Windows `setx` or the system settings; Linux a profile file with mode 600).
Never type values into chat, a doc, a commit or a log.

| Variable | Meaning |
|---|---|
| `PVE_HOST` | cluster address (host name or IP; the scripts add `https://` and the API port) |
| `PVE_TOKEN_ID` | API token id in the form `user@realm!name` |
| `PVE_TOKEN_SECRET` | the token's secret |
| `BF_CPREPO` | Windows pool (`pve.ps1`): path of the local `cp-linux-hardening` checkout. Its commit id is recorded only when the guest cannot say which commit it downloaded. Default: a fixed folder on Windows hosts, `~/cp-linux-hardening` elsewhere |
| `BF_CPZIP` | Windows pool: the GitHub branch zip the guest downloads and plays (default: `https://github.com/IRIT-able/cp-linux-hardening/archive/refs/heads/main.zip`; main holds the Windows scripts since the windows branch was merged into it). Point it at another pushed branch to test unmerged fixes. The unpacked folder name is derived from the URL |
| `BFL_CPREPO` | Linux pool (`pvel.ps1`): path of the local toolkit checkout (default `~/cp-linux-hardening`) |
| `BFL_CPBRANCH` | optional: a branch of that checkout to copy into Linux/FreeBSD guests instead of downloading `main` |
| `BFL_ISODIR` | Linux host: folder of verified vendor ISOs (default `~/bfl-iso`) |
| `BF_VMROOT` | Linux host: scratch folder (default `~/BluefireVMs`) |

The token lives only in the host's environment. Where else secrets live (all outside git, see `.gitignore`):

| File | Holds |
|---|---|
| `lab/practice-vms.json` | `studentPassword`, the `student` password baked into every template |
| `lab/proxmox/vms/<name>.json` | per-practice-VM state, including that VM's coach debug passphrase |
| `lab/proxmox/rounds/<name>-<time>/` | one round: README, forensics report, config, log, debug view (answers) |
| `lab/proxmox/results.ndjson` | one JSON line per scored round |
| `lab/scenarios-hand/` | hand-made scenarios that hold their answers (Linux pool) |
| `lab/proxmox/pve.json` | node, storage, pool and template ids (copy `pve.example.json`; Linux host: `pve-linux.example.json`) |

Ask the coordinator for `practice-vms.json` through a private channel. Do not regenerate the token; the owner
rotates it.

### 3.3 Configure and verify

```powershell
Copy-Item lab/proxmox/pve.example.json lab/proxmox/pve.json     # Linux host: pve-linux.example.json
# edit pve.json: node, storage, isoStorage, net, virtioIso, templates (ids)
. ./lab/proxmox/pve.ps1        # Linux host: . ./lab/proxmox/pvel.ps1
Get-PveInfo                    # lists nodes, storages, bridges, ISOs; proves the token works
Get-PveVms                     # practice VMs this host knows about
```

`Get-PveInfo` prints what the token can see. Other nodes may be invisible to it; that is expected.

### 3.4 Toolkit source for the rounds

- **Windows pool:** the guest downloads the toolkit from the branch zip in `BF_CPZIP` (default: IRIT-able
  `main`). It must be a pushed branch. The round reads the commit id from the zip the guest got; the host's local
  checkout (`BF_CPREPO`) only fills in when the guest cannot be asked. Pull and push before a round, or use the overlay tools. `$CpDir` (the unpacked folder) is
  derived from the URL; it assumes the Windows scripts are in the branch's `windows/` folder.
- **Linux pool:** the guest downloads `IRIT-able/cp-linux-hardening` `main` (the URL is fixed in `pvel.ps1`) unless
  `cpBranch` is set in `pve.json` (or `BFL_CPBRANCH`): then that branch of the `BFL_CPREPO` checkout is copied in through
  the guest agent. `cpBranchBsd` does the same for FreeBSD.
- `lab/local/local.ps1` uses `D:\BluefireVMs` on Windows for scratch (`BF_VMROOT` elsewhere), and `lab/make-iso.ps1`
  builds ISOs with Windows IMAPI2 (a Linux controller uses `xorriso`).

### 3.5 Templates (once per OS, then reused)

Templates are fresh unattended installs on the cluster, not disk imports. Keep them; do not delete.

Windows (`pve.ps1`): `New-PveTemplate ws2022` or `win11` installs from the ISOs on cluster storage with an answer CD
(account `student` as administrator, the `bf-launch` task, virtio guest tools: guest agent and console clipboard).
Windows 11 needs two console clicks by a person: "I don't have a product key", then Tamper Protection off at the
desktop. `Complete-PveTemplate <os>` checks Tamper Protection is off and records the template id in `pve.json`.

Linux (`pvel.ps1`): `New-PveLinuxTemplate debian12` (also `ubuntu2404`, `ubuntu2204`, `mint213`, `mint22`,
`freebsd15`) remasters the verified vendor ISO with an answer file (`lab/proxmox/linux/*`, FreeBSD
`lab/proxmox/freebsd/installerconfig`) that installs unattended, then `bf-firstboot.service` installs the guest
agent and SSH server with stock settings, sets autologin for `student`, installs `bf-launch.service` and powers off.
`Complete-PveLinuxTemplate <os>` boots it once, checks it through the agent (student in sudo, launcher present,
autologin, no other accounts, no `/etc/bluefire-practice-vm`), empties `/etc/machine-id` and converts it. An install
that stops on a screen has no guest agent: `python3 -I lab/proxmox/pve-screen.py <vmid> shot.png` saves the console
as a PNG. Ubuntu 24.04's desktop installer ignores `shutdown: reboot`, so a late-command reboots it after 90 s.

### 3.6 Build practice VMs

```powershell
New-PvePracticeVms <blind scenario>, <blind scenario>          # Windows, as many at once as the pool has room for (3), the rest queue
New-PveLinuxPracticeVms <blind scenario>, <blind scenario>     # Linux host
```

Only blind scenarios are built (section 6 has how to point the scripts at a blind tree): one that is in the public
`scenarios/` folder is refused before anything is uploaded. `-AllowPublic` is for engine and build tests.

A build makes a linked clone, attaches the tools CD (the `bluefire` binaries; Windows also `installers\`; re-uploaded
only when its hash changes) and a scenario CD (holds the answers; deleted from cluster storage after the build),
and boots it. The build is accepted only when the guest agent shows the launcher gone and `C:\Bluefire`
(`/opt/bluefire`), `README.html` and the Forensics Question files present; then the VM shuts down, CDs come off and
snapshot **`practice`** is taken. Server builds take about 22 minutes with 4 in parallel. If the shell dies mid-build:
`Resume-PvePracticeVms <names>` / `Resume-PveLinuxPracticeVms <names>`. Watch: `Watch-PveVm <name>`,
`Watch-PveLinuxVm <name>`, or the dashboard `& ./lab/proxmox/watch.ps1` (works for both pools).

After a build, bluefire removes the launcher, its log, shell histories and the journal/event logs, so nothing on the
image gives away its answers (see the playbook for what that implies for scenario authors).

## 4. The round loop

Per practice VM. A Server round is about 10 to 15 minutes to final score; allow longer on a busy node.

**Windows**

1. `Start-PveRound <name>`: reverts to snapshot `practice` (one automatic retry if the first boot hangs), sets cores
   and memory from `pve.json`, boots, waits for the engine's first scoring pass, presses **Start round**
   (`POST /start` on the guest's loopback, no team ID), saves the README, then as `student` downloads the toolkit **from the
   pushed branch named in `$CpZip`** (not from the host's local checkout, so pull/push before the round, or use the
   overlay tools below) and runs `Forensics-Report.ps1` and the deep audit `Full-Audit.ps1` (below). Output in `lab/proxmox/rounds/<name>-<time>/`: `readme.txt`,
   `report.txt`, `audit.txt`, `audit-check.json`, `round.json`.
2. **Write the config** from `readme.txt` and `report.txt` only (plus the toolkit's own read-only audit output; section
   6). Follow `windows/CONFIG-FROM-README.md` in the toolkit repo (Linux: `docs/config-from-readme-linux.md`).
3. `Invoke-PveRun <name> <config.psd1>`: runs `CP-Run.ps1 -ForensicsDone` as `student` (a one-shot scheduled task,
   deleted right after it starts; stdin from NUL), waits for the run, then **settles**: presses the engine's own
   "Score now" (`POST /score`) every 15 s and waits until the score is at max, or has not moved for 3 minutes and two
   more passes with no background window still working (app updates, features, Defender scan do not count), up to 45
   minutes. It then **ends the round** (`POST /review`: one last pass, then the score is final), records that final
   score (an image built before the review page answers 404: its round stays open and it has no key), and only then
   collects the run log, `CP-Errors`, per-module `[t]` timings and the coach debug view, computes
   the misses and appends a line to `results.ndjson`. `Complete-PveRun <name>` redoes this collection if the shell died.
   **Hard images:** `Invoke-PveRun ... -KeepOpen` (Linux: `Invoke-PveLinuxRun ... -KeepOpen`) settles, saves the
   scripts' own score in `alone.json` and leaves the round open. Hunt by hand with what a player sees, inside the round's
   time, then end it with `Complete-PveRun <name>` / `Complete-PveLinuxRun <name>`: the row gets the end score, and
   `alone` and `kind: hard` with it.

**Linux and FreeBSD**

1. `Start-PveLinuxRound <name>`: same revert, boot, start; saves `readme.txt` and the Forensics Question files; as
   `student` (through `sudo -A` and a one-time askpass helper, in a detached `systemd-run` unit) fetches the toolkit,
   writes the forensics report (read-only sections of `forensics-helpers.sh`), then runs `run-all.sh --audit`
   (`audit.txt`) and `recon.sh` (`recon.txt`; on FreeBSD `full-audit.sh`) side by side: both are read-only and keep
   separate logs. It stops with an error if the toolkit did not arrive, instead of auditing nothing.
2. Write `config.conf` from README + report + audit (`docs/config-from-readme-linux.md` in the toolkit repo).
3. `Invoke-PveLinuxRun <name> <config.conf>`: appends `ENABLE_LOCKOUT="yes"` and `FORENSICS_DONE="yes"` (nobody is at a
   terminal), re-copies the toolkit branch so fixes made after step 1 are played, answers Forensics Questions
   automatically (`forensics-answer.py --apply`), then `printf 'APPLY\n' | sudo -A env CP_ASSUME_YES=1 ./run-all.sh --apply`;
   settles, collects, appends to `results.ndjson` (with `runExit`, run-all.sh's exit status). Settling presses the
   engine's own "Score now" (`POST /score`) every 20 s and stops at the maximum, at time up, or when the score has held
   for 2 minutes over at least two passes (`-SettleMinutes` for longer; 30 minutes at most). Then it ends the round and
   records the final score before it opens the debug view, as on Windows (an image built before the review page keeps
   its round open, and has no key to save). `Complete-PveLinuxRun <name>` recollects.

**The deep audit is part of every round and replay**, on both sides: `Full-Audit.ps1` (`audit.txt`), `recon.sh --deep` or, on FreeBSD,
`full-audit.sh` (`recon.txt`). When it ends the host checks that it really finished: every section the guest's own copy of the script
names, the findings list, and the completion line if the script prints one. If something is missing it runs once more, when at least
45 minutes plus the time of the first try are left. Then the round goes on either way. The screen says `deep audit: complete, 17/17
sections, ...` or `DEEP AUDIT INCOMPLETE, not a normal round`, and names sections that reported a failure. The row records it
(section 5), and `misses.py` leaves such a round out of its numbers.

**A lost scoring program makes the round void.** Before paste 2, after it, while the score settles and when the round is ended, the
host notices when the engine stops reporting. A single failed read is an agent blip. After three failed reads in a row, each with the guest
itself saying that the engine's service is down or its file is gone, `Invoke-PveRun` / `Complete-PveRun` (and the Linux ones) stop within
about 3 minutes with `VOID round, not a score`. They write a row with `void: true` and no score, and set the VM's phase to
`VOID round, no score: ...`. On Windows the row says whether Defender logged a detection on the engine's path. A void round is no first
pass: revert and play it again; if the engine is lost again, rebuild the image. The only Defender
exclusion a practice image gets is the scoring engine's own file, `C:\Bluefire\bluefire-engine.exe` (`Add-PveEngineExclusion`).

**After each round** the host reads the `MISSES:` list (diagnosis only, from the coach view) and for each miss decides:
toolkit bug (fix the toolkit, commit locally), scenario/engine bug (report to the coordinator, do not edit the scenario
if it is blind), or acceptable (document why). A fix is proven by a replay: revert to `practice` and play again with
the fixed toolkit (Linux: the checkout's `cpBranch` is re-copied, so no push is needed first; Windows: copy the changed
scripts into the guest with `lab/proxmox/tools/overlay.ps1 <name> <files>` once `Start-PveRound` has fully returned,
re-check evidence with `tools/rereport.ps1 <name>`, and `tools/guest.ps1 <vmid> <script.ps1>` runs a read-only diagnosis
script in a guest). These helpers are in `lab/proxmox/tools/` (section 10).

**Sizes.** Memory and cores are reset from `pve.json` on every revert. Fix them in the file, never on the VM.

## 5. Scoring and logging

Score comes only from Bluefire's engine inside the VM (`http://127.0.0.1:8640/api/report`; the host reads it
through the guest agent). Points = `points + penalties` (penalties are negative); `max` is the sum of scored items.

One line per round is appended to `lab/proxmox/results.ndjson` (git-ignored; each host keeps its own, the coordinator
merges them by hand). Fields:

| Field | Meaning |
|---|---|
| `ts`, `name`, `scenario`, `seed`, `os` | when, practice-VM name, scenario id, seed, template key |
| `score`, `points`, `penalties`, `max`, `found`, `scored`, `pct` | the engine's report; `pct = score / max` |
| `roundSec`, `forensicsSec` (Linux: `auditSec`), `runSec`, `totalSec` | engine round time, host-side durations |
| `timings` | `[t]` lines from the toolkit's run log: seconds per module (find slow modules) |
| `misses` | rows of the debug view not fully earned, with the check id, state and points |
| `errors` | Linux: count of `[ERROR]` lines in the run log (Windows: `cp-errors.txt` in the round folder) |
| `scriptsCommit` | short id of the toolkit commit played, read from the archive the guest unpacked (`branch@commit` for a copied branch) |
| `toolkitCommit`, `toolkitHash`, `toolkitSource` | the full commit id, a SHA-256 over every toolkit file as it was right before paste 2, and where it came from (URL or `branch <name>`). `toolkitCommit` is null when the guest could not be asked: then `scriptsCommit` is only the host's guess |
| `overlay`, `overlayFiles` | true when a toolkit file was changed or added between the download and paste 2 (`tools/overlay.ps1`, a hand edit), and which files. null = unknown |
| `roundKind`, `firstPass`, `replay`, `heldOut` | `first`, `replay` or `held-out`, set by the pipeline: any earlier scored round of the same scenario makes a round a replay, and so does "replay" in `note`. `heldOut` stays true on a held-out scenario's replays |
| `checkTypes`, `missCount` | per check type: checks, missed, points lost and possible, penalties, group parts. No ids or titles. `tools/misses.py` reads it |
| `auditComplete`, `audit` | did the deep audit run to the end (null = not known), and the check itself: `run`/`expected` sections, `missing`, `failed` and `skipped` sections, `empty` ones, `sec`, findings as `p1`/`p2`/`p3`, `attempts`, and `why` when it is not complete |
| `auditCoverage` | per category, for `missed` and `fixed` checks apart: how many the audit `flagged` (a finding names the check's target), `shown` (in the text, no finding), `notShown`, or `unsure`; `flaggedP`: the flagged ones by priority; `elsewhere`: not in the deep audit but in another report of paste 1. Not for held-out rounds |
| `void`, `voidReason`, `voidAt`, `engine`, `defender` | only on a round whose scoring program was lost: `score`, `points`, `max` and `pct` are null, so nothing counts it. `voidAt` is the step, `engine` the service state and whether its file was there, `defender` (Windows) whether it logged a detection on it (null = could not tell) |
| `note` | free text; put `blind-1 first pass` or `replay after <fix>` here |
| `dir` | the round folder (README, report, config, run log, debug view) |

A round played by the other host and seen only by the dashboard is logged with `host: other` when it ends. Rules:

- The pipeline marks first passes and replays itself. Still put `replay after <fix>` in `note`, so the reason is on record. **Blind first-pass scores and replay scores are reported
  separately**; never average them or replace a first pass with its replay.
- Rows from before 2026-12-23 lack the `toolkit*`, `overlay`, `roundKind` and `checkTypes` fields, and their `scriptsCommit` on
  the Windows host is the host's checkout, not what the guest downloaded. `misses.py` still reads them.
- **Which commit is this hash?** `lab/proxmox/tools/toolkit-hash.sh <commit> [checkout]` prints the `toolkitHash` of any commit.
- **Held-out scenarios.** `Set-PveHeldOut <scenario>` (loaded with `pve.ps1` / `pvel.ps1`) before its first round. It adds the name to
  `lab/proxmox/held-out.txt` (git-ignored). Its rounds record totals only: the debug view and the answer key are not fetched, and
  nothing about the misses is printed or saved. It is refused for a scenario that already has a score.

### Where points are lost

```bash
python3 lab/proxmox/tools/misses.py                                  # this host: missed checks by type, first passes only
python3 lab/proxmox/tools/misses.py --platform freebsd --by day --since 2026-12-20
python3 lab/proxmox/tools/misses.py win.ndjson lin.ndjson --json     # several hosts together, for another program
```

It names the biggest weakness, then lists per category (forensics, accounts, services, service settings, policies, files, malware,
software, updates, firewall + kernel, app settings) the checks missed, the points lost and the share of all lost points, for each
platform and over time. It prints no check ids, titles or answers. Held-out rounds appear as totals at the end. The categories come from
`docs/CHECKS.md` and from the engine the rounds are built with (`~/bf-round/dist/linux/bluefire types --markdown`, or `--types FILE`).

### What the deep audit missed

`misses.py` ends with a table per platform and time of how many scored checks the audit flagged, showed without a finding, or did not
show, and the categories it is blind to. A round whose audit did not finish is named and not counted (`--include-incomplete` counts it).

```bash
python3 lab/proxmox/tools/audit.py show <round folder>                          # every check with its answer: only after scoring, it names the plants
python3 lab/proxmox/tools/audit.py settle <round folder> <check id> not-shown   # or flagged P1, shown, not-applicable: for one it was unsure about
python3 lab/proxmox/tools/audit.py verify --script Full-Audit.ps1 --audit audit.txt      # did this audit finish? one JSON line
```

The match is made by a program from what `bluefire plan` says was planted (or, when the scenario is gone, from the check's title and
fix text) and only counts whole names: a path, account, service, registry value, package or setting. What it cannot decide it calls
`unsure`; settle those by reading the audit, and the counts follow. The per-check file `audit-coverage.json` holds answers and stays in
the round folder. A README task ("create a group") is left out, because an audit cannot show what does not exist yet.

Rounds from before these fields get them in a separate file, which `misses.py` finds by itself; `results.ndjson` is only read:

```bash
python3 lab/proxmox/tools/audit.py backfill lab/proxmox/results.ndjson --out lab/proxmox/audit-backfill.ndjson \
  --scenarios ~/bf-round/scenarios --bluefire ~/bf-round/dist/linux/bluefire --toolkit ~/cp-linux-hardening --since 2026-12-23
```

The round logic behind these fields is tested by `pwsh -File lab/proxmox/tests/round-records.ps1` (a fake guest; safe anywhere on Linux) and
`python3 lab/proxmox/tests/audit-tool.py`; `bash tests/run-tests.sh` runs these with every other test of the repository.

### Backups

`lab/proxmox/tools/backup/` keeps hourly copies of what only exists on the pipeline hosts: `results.ndjson`, the round log and task
files, the round folders, the blind scenarios, and the unpushed git work of every checkout (as bundles, plus uncommitted changes). It runs on a
Windows machine that has an SSH key for the hosts; nothing is installed on them. Credentials are not copied.

```powershell
copy backup.example.json backup.json     # the hosts and the folder; git-ignored
.\backup.ps1                             # one backup now, every copy checked
.\backup.ps1 -Install                    # every hour, as a scheduled task of the current user: no password stored, no window
.\backup.ps1 -Status                     # exit 1 when the last good backup is too old
.\backup.ps1 -Restore D:\empty-folder    # newest version, checked file by file, repositories cloned from the bundles; -Version, -HostName
```

Versions are kept hourly for 2 days and daily for 30. After a failure the folder holds `BACKUP-IS-FAILING.txt` and Windows shows a
notification; `LAST-SUCCESS.txt` has the time of the last good one, and so does `~/.bf-backup-last-success` on each host. (The task's own
"last result" is always 0, because the program that hides its window does not pass the exit code on.) A backup holds answers: keep it private.
- Results lines hold no secrets, but `dir` points at answers: do not publish the folders.
- A summary for the handoff doc is a table of scenario, seed, first-pass score, replay score, and what the toolkit fix was.

## 6. Blind-test protocol

Purpose: measure how the toolkit does on an image its author did not tune for.

1. **Author** writes N scenarios on a branch (`blind-1`, `blind-2`, ...; `blind-2` is at `8f72a7a`, unplayed) in `scenarios/` with engine support, fixtures and
   a `test/fix` script as needed, and passes `make test`. Blind branches live only in the **private** repo
   `8866CJ/bluefire-blind`, never on the public `IRIT-able/bluefire`. The branch is pushed there; the scenario ids are
   announced, not their contents. A host reaches the private repo only through its build step, with a read-only deploy
   key that Colby or Ian adds for that VM.
2. **Hosts** build those scenarios and play them. While playing a blind scenario a host must not open: the scenario
   yaml, its goldens in `internal/docs/testdata/<id>.*`, the answer key (`bluefire key`), the coach debug view before
   the run is scored, any `coach-keys/` file, or the git diff that added it. Do not `grep` the branch for its ids.
3. **Config** is written only from: the README on the image, the forensics report (or Linux forensics questions), and
   the toolkit's own read-only audit output (`Full-Audit.ps1`, `run-all.sh --audit`, `recon.sh`, FreeBSD
   `full-audit.sh`). No knowledge of the scenario's checks. The config uses the toolkit's documented keys.
4. **Run** once. Record the score as the **first pass** (`note: first pass`) with the misses.
5. **Diagnose** the misses with the debug view *after* the run. Classify each: toolkit missed or broke something
   (fix the toolkit), scenario check matched a stock line or could never pass (report to the author), or the README
   did not say it (accepted).
6. **Fix** the toolkit, commit locally, then **replay**: revert and play again. Record as `note: replay after <fix>`.
7. **Blind builds from another tree.** To build a blind branch without touching your main checkout, fetch it from the
   private repo with the deploy key, make a git worktree of the branch, build `dist/windows` and `dist/linux` there, and in one `pwsh` process load `pve.ps1`, set `$RepoDir` and
   `$BfExe` to the worktree, then call `New-PvePracticeVm <scenario>` or `New-PvePracticeVms` (its jobs take
   both overrides along). If a blind build fails, have someone else read the build log and report only the cause.
8. **Report** both numbers per scenario. Misses that came from a scenario bug are listed separately and do not count
   against the toolkit; the author fixes the scenario on its branch.
9. **Answer key after the round only.** Do not run `bluefire key` or write `coach-keys/` before or during a blind round.
   After the first pass is recorded, end the round on the image (POST `confirm=end` to `http://127.0.0.1:8640/review`) and
   read `/review` and `/review/key`. Until `pve.ps1`/`pvel.ps1` are changed to do this (first job after the move, see the
   hand-off page), skip their coach-key step for blind rounds.
10. Once a blind scenario is opened by anyone, it is no longer blind. Retire it from first-pass statistics and keep it
   as a regression scenario.

## 7. Patch, PR and merge flow

Hosts have no GitHub credentials and must not be given any.

1. The host commits locally in its checkout of the toolkit or bluefire, on a branch off the current upstream
   `main` (or `windows` for Windows toolkit work). Plain commit message, no co-author trailer, no footer. Include the
   `CHANGELOG.md` line in the same commit.
2. Export: `git format-patch --stdout origin/<base>..HEAD > <name>.patch`, then print its sha256
   (`sha256sum <name>.patch`, or `Get-FileHash <name>.patch`). Place the patch in the agreed shared folder and report
   the file name, sha256, the repo and the base commit.
3. The coordinator downloads the patch, **verifies the sha256**, applies it with `git am --keep-cr <name>.patch` on a
   fresh branch (so CRLF in scripts survives), runs the repo's tests, pushes to the fork (`8866CJ/...`) and opens a
   PR into `IRIT-able/...` `main` (toolkit Windows work: base `windows`).
4. The merger reviews and merges. Hosts then `git fetch` the merged base through the coordinator's refreshed copy or
   a new patch base, and drop their local commits that were merged.
5. Never commit image configs (`windows/configs/bf-*`), forensics answers, `lab/proxmox/rounds`, coach keys,
   `practice-vms.json`, `pve.json`, tokens, ISOs or installers. Check `git status` and `git diff --cached --stat`
   before every commit.
6. PR text: what changed, why, how it was proven (round, seed, score before and after). No "Generated with" footer.

## 8. Add a scenario or a check

- **Scenario**: see `CONTRIBUTING.md` ("Adding a scenario"). Short form: write `scenarios/<id>.yaml`; `bluefire validate`
  and `bluefire plan --seed N`; add `test/fix/<id>.sh` (or `.ps1`) that fixes everything; add it to
  `test/docker/all.sh` for Linux; `go test ./internal/docs -update` and review the goldens; `make docs`; `make test`.
  For blind scenarios the author does not play them.
- **Check**: see [docs/NEW_CHECK.md](../../docs/NEW_CHECK.md). A check needs `Describe`, `Inject`, `Check`, `Revert`,
  a fixture, and must pass the lifecycle harness on the fake host (and a real target). Every check must start failing
  after `Inject` and pass after the documented fix; a check that already passes on a stock image is a bug
  (section 9, "checks matching stock lines").
- Both: add a `CHANGELOG.md` line, regenerate `schema/` and `docs/CHECKS.md` with `make docs`.
- A hand-made scenario that must stay private (it holds answers) goes in `lab/scenarios-hand/` (git-ignored); the
  Linux pool looks there as well as `scenarios/`.

## 9. Failure playbooks

Each entry: symptom, cause, what to do. The fix commits are named so you can read the code.

**Defender restarts during a Windows build.** Symptom: a build fails on `Set-MpPreference` or an exclusion cmdlet with
error `0x800106ba` or `0x800106b5`. Cause: a Defender platform update restarted its service mid-build. The host
retries those cmdlets up to 4 times, 15 seconds apart (bluefire PR #8, commit `6149eff`).
If it still fails, build again (`Resume-PvePracticeVms`). Other Defender facts: the tools CD excludes `C:\bf` and the
build process only while a build runs (cloud ML killed new builds), and removes the exclusion on every exit path.
Never remove the `C:\CyberPatriot` exclusion.

**Windows Update during a build.** The tools CD pauses `wuauserv` and `UsoSvc` only while building (a cumulative
update once pended a reboot and failed every later feature step); it restores the exact start values on every exit
path, and skips pausing when the scenario scores Windows Update. If features fail with "parent features are
disabled" or time out, the engine falls back to `dism.exe /enable-feature /all`.

**Windows 11 builds: the clock and the disk.** The wait for Windows Update adds its minutes up round by round, because a clone's
clock starts some hours off and is set right in the middle of it. After the wait the build makes room when less than 8 GB are free
(`BF-DISK:` in the log: downloaded updates, old component versions, then compressed system files). With less than 3 GB left it
stops and says that the disk is full. Before this, every installer ended with `exit 1603` on such a disk, which looks like a bad
installer and is not one.

**Slow scoring on a Server image.** Symptom: every scoring pass takes minutes and `powershell.exe -NoProfile -Command 1`
takes over a second. The clone's first boot discarded PowerShell's compiled .NET libraries. Builds now compile them
(build log: `PowerShell libraries: N loaded uncompiled, compiled in N s`); an older image needs a rebuild.

**Guest-agent blips.** Symptom: `PID ... does not exist`, `agent is not running`, timeouts while the guest is busy.
The agent drops out for a moment under load (a running `CP-Run`, a busy shared node, Windows 11). Handled already:
`Invoke-PveGuest` re-runs a command (at most 3 tries), `Write-PveGuestFile` retries, `Start-PveRound` retries the
report fetch 5 times, exec-status polling rides out drops, a build counts a missing `bf-launch` as failed only after 3
probes in a row. If a round still ends without `report.txt`/`round.json`, run `Start-PveRound` again (it reverts),
or `Complete-PveRun` if only the collection failed. A reverted guest that hangs on first boot (0% CPU, memory full,
agent silent) is reverted and booted once more automatically. A report job can take up to 40 minutes on a busy node.

**The scoring program is gone.** Symptom: `VOID round, not a score`, and `/api/report` refuses connections. Cause seen: Defender
quarantined `bluefire-engine.exe` on an older Windows image (a false alarm). Section 4 says what the pipeline records. Replay it, or
rebuild the image with the current engine.

**Domain controller promotion.** A DC build promotes, reboots, and `bf-launch` still holds the local `student`
credential (gone on a DC; events 4625 / `0xC0000064`). The host re-registers the task as `<NETBIOS>\student` through
the agent, once per VM, passing the password through a temporary file the guest deletes (never a command line or a
log), and adds `student` to Domain Admins by SID `-512`, which the build's GPO edits need (commit `233bece`). The
temporary file gets a new name on every try, because a timed-out agent file-open once kept the old one locked for 56
retries (`3d45840`). If a relaunch loops, look for a stale `bf-relaunch*` temp file in the guest and delete it.

**Npcap and other installers that cannot be silent.** Nmap's installer runs Npcap's, which cannot install silently
and hung a build for 20 minutes; Nmap is now planted as a portable archive in Downloads (`e8f5b5d`). If a build sits
for 20 minutes on `Wireshark-*.exe` (netops, dispatch) the same applies: ask the scenario author to swap in a
portable or silent installer. Installers are looked up ignoring case, spaces and punctuation.

**sysctl.d ordering (Linux scenarios).** The toolkit sets kernel values by editing `/etc/sysctl.conf` and running
`sysctl --system`; `sysctl.conf` is applied last and wins. A scenario that plants a weak value in a `sysctl.d` drop-in
must name the file so it is read after other drop-ins that set the same key (blind-1 renamed its planted files to
`zz-*.conf`, commit `b61b80b`) and must give the check the `file:` it scores, or the plant is overridden before the
check ever sees it. Check the planted file name and the effective value (`sysctl -n <key>`) after a reboot.

**Checks that match stock lines.** A check must fail on a freshly built image and on a stock install of the OS.
Blind-1 had two FreeBSD checks that already passed on stock config (commit `b88830f`); a test now asserts that every
line-based backdoor passes only once its plant is undone, and the fake FreeBSD sudoers holds the stock `Defaults`
line. When a first-pass run shows 0 misses for a check that no hardening ought to catch, suspect the check.

**History and journal wiped after the build.** The build deletes shell histories, the launcher log and the journal
or event logs so the image holds no answers. Consequences: a forensics question must not depend on evidence the
cleanup removes. Evidence that must survive is planted after cleanup (`check.AfterCleanup`, used by
`forensics.eventlog`, commit `3f4cddc`) or lives in files. A Windows feature or Linux log a check needs may be empty on
a fresh image; plant it explicitly.

**Other lessons built in.**
- The template's `bf-launch` startup trigger never fires by itself; the host runs the task through the agent while
  nothing else is building.
- PowerShell 5.1 serializes an empty pipeline as `{}` (truthy): build-probe fields are strings. `schtasks` prints a
  warning on stderr: guest scripts that call it use `$ErrorActionPreference = 'Continue'`.
- `make-iso.ps1` needs `FreeMediaBlocks = 0` (CD size limit) and writes the ISO as `.part`, then renames it (a killed
  run once uploaded a truncated ISO).
- A hardening run sets `Lsa DisableDomainCreds`; a second run could not store `student`'s password for the task, so
  `Start-PveStudentJob` lowers it while the task is created and restores it (`e775ccd`).
- BITS refuses jobs for an account with no interactive logon (`0x800704DD`); the Windows host creates and removes BITS
  jobs as SYSTEM through a one-shot task (`25f2319`). `bitsadmin` needs inner quotes escaped as `\"` (PR #8,
  `ab9baa5`).
- A scenario's `win.*` plant that `secedit` refuses (for example `MaximumPasswordAge 0`) fails the build; use a legal
  value (`04293f0`).
- Linux: Debian mounts `/run` noexec, so the askpass helper lives in `~/.cache`; the FreeBSD guest agent has no
  `/usr/local/bin` in `PATH`, so call `python3` by full path; the FreeBSD guest writes files in pieces under 1.2 KB.
- Shell and pool hygiene: guest-side `[t]` timings tell you which toolkit module is slow; a module over 60 s is worth
  a look (Windows: renamed-tool scan, Defender).

## 10. Windows host section

> **MARKER: owned by the Windows pipeline host.** Its day-to-day runbook is `lab/proxmox/RUNBOOK-WINDOWS-HOST.md` (merged,
> PR #9), with helper scripts in `lab/proxmox/tools/`. Read it for the Windows loop, `results.ndjson` annotations, and the
> failure table. It refers to `PVE.md` and `PVE-LINUX.md`; those names now point to this file. Do not write host-specific
> details here; the host updates its own file by patch.

Expected content of that file: the host's tool versions, how `PVE_*` variables are set on that VM, where the toolkit
checkout lives, its round-by-round habits (which seeds and scenarios were played), Windows-only failure modes seen
there, and how it exports patches.

## 11. Linux host section

> **MARKER: owned by the Linux pipeline host.** This section is replaced by a pointer to
> `lab/proxmox/RUNBOOK-LINUX-HOST.md`, which the Linux host sends as its own patch. Until that file exists, use
> sections 3 to 9. Do not write host-specific details here.

Its day-to-day runbook, `lab/proxmox/RUNBOOK-LINUX-HOST.md`, comes through its own PR from the Linux host; link and read it
next to this file once merged.

Expected content of that file: tool versions (`xorriso`, `openssl`, `python3`), where the vendor ISOs and their
checksums are kept (`BFL_ISODIR`), `cpBranch` practice, distro-specific failure modes (Ubuntu 24.04 installer reboot,
Mint, Debian `noexec` `/run`, FreeBSD agent `PATH`), and how it exports patches.

## 12. Command reference

`bf` (`lab/proxmox/bf`) wraps every action below as one command for people, scripts and any AI tool, and checks the rules itself:
[quick start](../../docs/BF-QUICKSTART.md), [for agents](../../docs/BF-AGENTS.md), [every action](../../docs/BF-INVENTORY.md). The functions keep working as before.

| Command | Does |
|---|---|
| `Get-PveInfo` | what the token sees: nodes, storages, bridges, ISOs |
| `Get-PveVms` | known practice VMs and status (`building`, `ready`, `playing`, `played`) |
| `New-PveTemplate` / `Complete-PveTemplate` | Windows template, once |
| `New-PveLinuxTemplate` / `Complete-PveLinuxTemplate` | Linux/FreeBSD template, once per OS |
| `New-PvePracticeVms <scenarios>` / `New-PveLinuxPracticeVms <scenarios>` | build (max 3 at a time) |
| `Resume-PvePracticeVms` / `Resume-PveLinuxPracticeVms` | continue interrupted builds |
| `Watch-PveVm` / `Watch-PveLinuxVm` / `watch.ps1` | follow a build or the whole pool |
| `Start-PveRound` / `Start-PveLinuxRound` | revert, boot, start, README, forensics, audit |
| `Invoke-PveRun` / `Invoke-PveLinuxRun` | play the config, settle, score, log |
| `Complete-PveRun` / `Complete-PveLinuxRun` | recollect a finished run |
| `Remove-PveVm <name>` | delete one practice VM you built |
| `Set-PveHeldOut <scenario>` | before its first round: record totals only |
| `python3 lab/proxmox/tools/misses.py` | where points are lost, and what the deep audit is blind to |
| `python3 lab/proxmox/tools/audit.py show / settle / verify / backfill` | the deep audit against the scored checks |
| `lab/proxmox/tools/backup/backup.ps1` | hourly backups of the hosts' results and unpushed work; `-Status`, `-Restore` |
| `bash tests/run-tests.sh` | every test of this repository with one table; no GitHub Actions |
| `bluefire validate / plan / key / readme` | scenario work on the host (the key is coach-only; blind players never run it) |

Related: [AGENTS.md](../../AGENTS.md) · [CHANGELOG.md](../../CHANGELOG.md) ·
[docs/HANDOFF-TO-NEW-AGENT.md](../../docs/HANDOFF-TO-NEW-AGENT.md) · [docs/NEW_CHECK.md](../../docs/NEW_CHECK.md) ·
[CONTRIBUTING.md](../../CONTRIBUTING.md).
