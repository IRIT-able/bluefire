# Runbook: the Windows practice host (Proxmox, Linux controller)

This runbook covers the Windows Server 2022 and Windows 11 practice rounds, driven from a Linux controller
VM. It is written for any operator, human or automated. [PVE.md](PVE.md) describes the cluster and the
helper functions. [PVE-LINUX.md](PVE-LINUX.md) is the same pipeline for Linux and FreeBSD guests. This
file covers how to run it day to day, and every failure seen so far.

The loop:
1. Build a VM from a scenario.
2. Start a round.
3. Write a hardening config from the README and the forensics report.
4. Run it and record the score.
5. Fix the hardening scripts (not the scenario) when a check is missed.
6. Remove the VM.

Nothing in this file is secret. Never copy IP addresses, token IDs or secrets, or the student password, into
this repo. It is public.

---

## 1. Controller setup (once)

A Linux VM with network access to the Proxmox API and to GitHub. Ubuntu 24.04 is known to work.

| Need | Why |
|---|---|
| PowerShell 7 (`pwsh`) | `pve.ps1` and the helpers are PowerShell 7 scripts |
| `git` | the bluefire repo, and cp-linux-hardening (the hardening scripts) |
| Go (the version in `go.mod`) | build the `bluefire` binaries |
| `xorriso` | builds the tools and scenario ISOs (`New-IsoFromFolder` in `lab/local/local.ps1`) |
| `tmux` | long builds and runs must survive a dropped shell |
| `python3` | small JSON edits of `results.ndjson` |

There is no `make` and no `gh` on the controller. Build with `go build` directly (below). Hand changes to
whoever pushes as patch files (section 9).

**Repos**
- `~/bluefire`: this repo, on the branch you play from.
- `~/cp-linux-hardening`: the hardening scripts. Run `git pull` before every round: rounds download the
  pushed branch named in `$CpZip` (`pve.ps1`), not your local checkout.

**Binaries** (rebuild after every engine change; the tools ISO is keyed by their hash and re-uploads itself):
```bash
cd ~/bluefire
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -mod=vendor -trimpath -o dist/windows/ ./cmd/...
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -mod=vendor -trimpath -ldflags "-s -w" -o dist/linux/   ./cmd/...
```
`dist/windows/*.exe` go on the tools CD. `dist/linux/bluefire` validates scenarios and writes coach keys on the
controller. Windows-only engine code (`internal/host/windows*.go`) is not compiled by a Linux `go vet`; check
it with `GOOS=windows go vet ./internal/host`.

**Credentials (values never in git, never printed):**
- `PVE_HOST`, `PVE_TOKEN_ID`, `PVE_TOKEN_SECRET`: environment variables set in the login profile. Run commands
  through `bash -lc '...'` so they are loaded.
- `lab/practice-vms.json`: the student password of the templates. Git-excluded. `pve.ps1` reads it; nothing
  else should.
- `~/.git-credentials` (or an SSH key): push access to the fork, if this machine pushes at all.
- `lab/proxmox/pve.json`: cluster names and the pool caps. It is the cluster owner's file: edit locally and
  never commit your edits.

**Git-excluded working data** (`.git/info/exclude`): `lab/proxmox/rounds/` (READMEs, reports and configs,
which give away answers), `lab/proxmox/vms/` (per-VM state with coach passphrases),
`lab/proxmox/results.ndjson`, `coach-keys/`, `installers/` (third-party installers the scenarios plant).

## 2. Capacity: 3 at a time, the 2/1 cycle

- The pool hookscript allows **3 running VMs** (`runningLimit`) beside the Linux pool's 3, and caps
  both pools together at 30 cores, 66 GB RAM and 600 GB declared disk (`coreLimit`, `ramLimitGB`, `diskLimitGB`).
  A 4th start is refused by the cluster. `New-PvePracticeVms` starts only as many builds as the pool has room for
  (`runningLimit`, default 3, less the VMs already running) and starts the rest as those finish. Play at most 3 at once.
- Alternate the mix so both OSes get coverage. One batch is 2 Server 2022 and 1 Windows 11, the next is
  2 Windows 11 and 1 Server. When one OS runs out, fill with the other.
- A built VM that is shut down does not count as running. Stopped VMs still count against the declared-disk
  cap: remove each VM as soon as its round is logged.
- Only touch VMs in your own pool. Never delete anything outside it.

## 3. A round, command by command

All commands run from `~/bluefire` in `pwsh` with `. ./lab/proxmox/pve.ps1` loaded. Long steps go in tmux:
```bash
tmux new -d -s build1 "bash -lc 'cd ~/bluefire && pwsh -NoProfile -Command \". ./lab/proxmox/pve.ps1; \\\$RepoDir = Join-Path \\\$HOME bf-blind; \\\$BfExe = Join-Path \\\$HOME bf-blind/dist/linux/bluefire; New-PvePracticeVms <blind scenario>, <blind scenario>\" 2>&1 | tee ~/logs/build1.log'"
lab/proxmox/tools/buildwatch.sh &     # returns when a build log gains a DONE: or FAILED line
```

1. **Build:** `New-PvePracticeVms <scenario>, ...` (parallel jobs) or `New-PvePracticeVm <scenario>` (one,
   in-process). A random seed is chosen. The VM is `bf-<short>-s<seed>`. A Server build takes about 20–30 min,
   a Windows 11 build longer. Progress: `Watch-PveVm <name>`, or `pwsh -File lab/proxmox/watch.ps1` for a
   dashboard. Ready means `DONE: <name> ready (snapshot 'practice')`. The coach key it prints is the answer
   key: don't open it before the round is scored.
2. **Start:** `Start-PveRound <name>` reverts to `practice`, boots, presses Start round, saves the README, and
   runs paste 1 as the student: it downloads the hardening scripts and runs `Forensics-Report.ps1`. Output:
   `lab/proxmox/rounds/<name>-<time>/readme.txt` and `report.txt`.
3. **Config:** write `rounds/<dir>/cp-config.psd1` from those two files only (section 5).
4. **Run:** `Invoke-PveRun <name> rounds/<dir>/cp-config.psd1 -Note '<what this run is>'`. This is paste 2: it
   writes the config in the guest and runs `CP-Run.ps1 -ForensicsDone` as the student. It then waits until the
   score reaches the maximum or stops moving, and until background windows (app updates, features) finish. It
   appends a line to `results.ndjson` and prints the score and the misses. `Complete-PveRun <name>`
   re-collects if the host shell died.
5. **Diagnose (only after scoring):** misses come from the coach debug view. Now, and only now, you may read
   the scenario yaml and the coach key to understand a miss.
6. **Fix and prove:** change cp-linux-hardening generally (section 6). Start a fresh round on the same VM
   (`Start-PveRound` reverts to the clean snapshot), copy the changed scripts in with
   `tools/overlay.ps1 <name> <files>`, re-check the evidence with `tools/rereport.ps1 <name>`, and run again.
   Repeat until it scores 100%.
7. **Remove:** `Remove-PveVm <name>`.

`tools/guest.ps1 <vmid> <script.ps1> [timeout]` runs a read-only diagnosis script in a guest (build log at
`C:\Windows\Temp\bf-build.log`, services, files).

## 4. Blind rounds (scenarios you have not seen)

**Only blind scenarios are built and played** (Colby, 2026-12-22), on Windows and Linux: no public easy, medium or hard
ones. The build commands refuse any scenario whose yaml is in `scenarios/` of the checkout the scripts are loaded from,
before anything is uploaded or cloned, so load them from the public `main` checkout and point `$RepoDir` at the blind
tree. For an engine or build test only, add `-AllowPublic` (or `"allowPublicScenarios": true` in `pve.json`, and take it
out again afterwards).

A scenario author publishes a branch (e.g. `blind-1`). Play it without reading it first:
```bash
git -C ~/bluefire fetch <remote> blind-1
git -C ~/bluefire worktree add --detach ~/bf-blind <remote>/blind-1
cd ~/bf-blind && ln -s ~/bluefire/installers installers   # the planted installers live in the main checkout
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -mod=vendor -trimpath -o dist/windows/ ./cmd/...
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -mod=vendor -trimpath -ldflags "-s -w" -o dist/linux/   ./cmd/...
```
Build and start rounds from `~/bluefire` with the blind tree swapped in, in one process:
```powershell
. ./lab/proxmox/pve.ps1; $RepoDir = '/home/<you>/bf-blind'; $BfExe = '/home/<you>/bf-blind/dist/linux/bluefire'; New-PvePracticeVm <scenario>
. ./lab/proxmox/pve.ps1; $RepoDir = '/home/<you>/bf-blind'; $BfExe = '/home/<you>/bf-blind/dist/linux/bluefire'; Start-PveRound <name>
```
`New-PvePracticeVms` works too: its jobs re-load `pve.ps1` and then take the caller's `$RepoDir` and `$BfExe` back
(older versions lost the override; section 8). Rules:
- Before the first pass, do not open the scenario yaml, testdata goldens, coach keys, the branch diff or
  build logs that print checks.
- The first pass uses the pushed hardening scripts, with no overlay and no hand fixes.
- Log the first pass, then read the yaml, fix, and replay.
- Report the blind first pass and the replay separately.
- If a build fails, have someone else read the build log and report only the cause, so the operator stays blind.

## 5. Writing the config from readme.txt and report.txt

The full guide is `.claude/skills/cp-config-windows/SKILL.md` in cp-linux-hardening (a plain Markdown file;
read it as the guide). `windows/cp-config.example.psd1` documents every key. The essentials:

- **Accounts.** `Admins` = the README's administrators (including `student`). `Users` = the other listed
  users. Anyone in neither list gets removed. `KeepPasswords` = admins whose password the README gives.
  `KeepGuest = $false` unless the README needs Guest.
- **Services.** `CriticalServices`: every service the README says must keep running (DNS, SMB, Print, WinRM,
  IIS, FTP, a named app service). `RemoteDesktop` and `FileSharing`: `on`, `off` or `leave`, as the README says.
- **Programs.** `RequiredApps` and `UpdateApps`: programs the README requires or wants kept up to date.
  `RemoveSoftware`: names from the report's installed-programs list that the README forbids (hacking tools,
  FTP servers, remote control, P2P, games, and so on).
- **Paths.** `KeepPaths`: business-data folders and files the README protects. `RemoveFiles`: planted files
  the report shows (hash dumps, password lists).
- **Forensics.** `ForensicsAnswers = @{ 1 = '...' }`: answer only from evidence the report shows under each
  question. A guess that costs nothing is fine; a wrong guess on a question with a penalty is not.
- **Fix.** The names in brackets in the report's "Extra findings" section, when the README does not
  contradict them. `RemoveRootCerts` takes thumbprints from `[RootCerts]` findings.
- Put a `#` comment above every line quoting the README or report text it comes from. The config is the
  audit trail.
- The config holds answers: it lives in `rounds/` and is never committed.

## 6. Fixing the hardening scripts

- A fix must work on a real competition image. Never match a scenario's names, seeds, file names or planted
  values. Detect the class of problem (for example, "a Run entry in the Default profile that starts a program
  outside Windows").
- The guest runs **Windows PowerShell 5.1**: no PowerShell 7 syntax (`??`, `?.`, ternaries, `-Parallel`,
  `ForEach-Object -AsJob`, and so on).
- Keep each file's encoding and line endings: check with `file`. Parse every changed script before using it:
  `[System.Management.Automation.Language.Parser]::ParseFile(...)` with 0 errors.
- `windows/tests/Test-AuditPreview.ps1` must pass. It is slow on a Linux controller; it runs in minutes on Windows.
- Prove the fix on a fresh round (section 3, step 6) before committing. No co-author or attribution lines in
  commit messages.

## 7. results.ndjson

One JSON object per line, appended by `Invoke-PveRun` / `Complete-PveRun`, then annotated by hand.

| Field | Meaning |
|---|---|
| `ts` | when the line was written |
| `name`, `scenario`, `seed`, `os` | the VM and what it was built from |
| `dir` | the round folder under `rounds/` |
| `points`, `max`, `pct`, `score` | score at the end (`score` = "points/max") |
| `penalties` | penalty points still active (README violations, such as a required service broken) |
| `found` / `scored` | checks earned / total checks |
| `misses` | checks not fully earned: `id [state] title: got/max` |
| `timings` | the run log's `[t]` lines (slow modules) |
| `forensicsSec`, `runSec`, `roundSec`, `totalSec` | paste 1 time, paste 2 run time, round start to final score, everything |
| `scriptsCommit`, `toolkitHash`, `overlay` | the hardening-scripts commit the guest downloaded, the hash of what it played, and whether an overlay changed it (RUNBOOK section 5) |
| `note` | what the run was (e.g. "BLIND first pass", "REPLAY after fixes", "regression sweep") |
| `roundKind`, `firstPass`, `replay`, `heldOut` | set by the pipeline since 2026-12-23; older rows have some of them added by hand |
| `auditComplete`, `audit`, `auditCoverage` | did Full-Audit.ps1 finish, its sections and findings, and how many scored checks it flagged, showed or did not show (RUNBOOK section 5) |
| `void`, `voidReason`, `defender` | the scoring program was lost, so there is no score: the row counts for nothing (RUNBOOK section 5) |
| added by hand | `blind` (boolean), `missCauses` (miss id → cause), `fixCommit` |

Report each round in one line: scenario, score, run time, misses (or "none").

## 8. Failures seen, and what handles them

Every fix in this table is on `main` (as of 2026-12-16, `48c3cc0`).

| Symptom | Cause | Handling |
|---|---|---|
| Build fails setting Defender preferences with `0x800106ba` / RPC unavailable | A Defender platform update restarted its service mid-build | Engine retries the Defender cmdlets 4 times, 15 s apart, while that error persists (`internal/host/windows.go`, `mpRetry`). If it still fails, rebuild with a new seed. |
| Builds killed or files vanish while bluefire builds | Defender's cloud protection quarantined the new build process | The tools CD adds a Defender exclusion for `C:\bf` and the build process only while bluefire builds, and removes it on every exit path (`lab/fast/run.ps1`). |
| `PID ... does not exist` / "agent is not running", mostly on Windows 11 | The guest agent restarted (updates, heavy load) | `Invoke-PveGuest` re-runs the command, at most 3 tries. `Write-PveGuestFile` retries. `Wait-PveStudentJob` treats a silent agent as "still running". |
| Domain controller build stops after the promotion reboot | `bf-launch` holds the local student's credential, which a DC no longer has | `Complete-PvePracticeVm` re-registers `bf-launch` as `<NETBIOS>\student` once (the "DC relaunch"). It puts student in Domain Admins, which the build needs to edit the domain's GPOs. The password goes through a temp file with a new random name on every try, because a timed-out agent file-open can keep a file locked in the guest for good. |
| A second run on the same VM: the student task cannot be created ("cannot find the file") | The hardening run sets Lsa `DisableDomainCreds=1`, so the task cannot store the student's password | `Start-PveStudentJob` sets it to 0 while it creates the task, then restores it. |
| BITS job plant fails: `0x800704DD` | BITS refuses jobs for an account without an interactive logon, and the build runs as a batch task | The engine creates and removes BITS jobs as SYSTEM through a one-shot scheduled task (`asSystem`). |
| BITS plant fails: "Invalid number of arguments" | A job name with spaces; PowerShell 5.1 passes embedded quotes to `bitsadmin` unescaped | The notify command's inner quotes are escaped as `\"`. |
| Blind builds through `New-PvePracticeVms` fail validation (older versions) | The parallel jobs re-loaded `pve.ps1`, which reset `$RepoDir` and `$BfExe`, so the main tree's scenarios and binary were used | Fixed: each job takes the caller's `$RepoDir` and `$BfExe` back. On an older checkout use `New-PvePracticeVm` (singular) in one process. |
| A reverted VM hangs on its first boot (0% CPU, memory full, agent silent) | Unknown, occasional | `Start-PveRound` reverts and boots once more. |
| Overlay or temp-file write fails: "being used by another process" | A timed-out agent file-open keeps that guest file locked | Use a new temp file name for every write (`tools/overlay.ps1` does). |
| Overlay seems to have no effect | The round's own script download finished after the overlay and replaced the files | Overlay only after `Start-PveRound` has fully returned. Check the hash it prints; re-run `rereport.ps1` and look for the new evidence. |
| `VOID round, not a score` | The scoring program is gone: Defender quarantined it, or its service was stopped | The row's `voidReason` and `defender` say which. `Start-PveRound` again (it reverts); if it is lost again, rebuild the image. Every build and round start excludes `C:\Bluefire\bluefire-engine.exe` from Defender (that file only): a warning there means it did not take. |
| Score keeps rising after the run "finished" | Background windows (app updates, a 20-min LibreOffice MSI) still working | `Complete-PveRun` waits for every window the run started (except the Defender scan), then for the score to stand still for 3 min and at least two forced scoring passes (`-SettleMinutes` for longer). |
| Wireshark/Npcap or Nmap installer hangs a build | Npcap's installer waits for a click | Nmap is planted as a portable zip. If a build sits on a `Wireshark-*.exe` / Npcap step for more than 20 min, stop it and report it to the scenario author. |
| Two silent uninstallers started together: the second program stays installed | NSIS uninstallers collide | The toolkit runs silent uninstallers one at a time (cp-linux-hardening `Uninstall-App`). |

## 9. Getting changes upstream: the patch flow

The controller commits locally; it does not push. The person or process that owns push access applies patches.
1. Commit on a local branch based on the current pushed branch. One topic per commit, with a message that says
   why. No attribution lines.
2. Make a patch and its checksum:
   ```bash
   git format-patch --stdout <base>..HEAD > ~/patches/<repo>-<base>..<head>.patch
   sha256sum ~/patches/<repo>-<base>..<head>.patch
   ```
3. Hand over the file and one line: `PATCH <repo> <branch> base=<hash> count=<n> sha256=<hash>`.
4. The pusher checks the sha256, runs `git am`, runs the checks (gofmt, vet, tests, Test-AuditPreview), pushes
   and opens or updates the PR.
5. Move your checkout onto what was pushed (`git fetch` then `git reset --keep <remote>/<branch>`). Uncommitted
   work survives `--keep`.

Never commit `lab/proxmox/pve.json` edits, `rounds/`, `vms/`, `coach-keys/`, `results.ndjson`, `installers/`,
`lab/practice-vms.json` or any config.
