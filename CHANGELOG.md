# Changelog

This file logs what changed in bluefire: the scoring engine, the check kinds, the scenarios, the Proxmox practice-round pipeline (lab/proxmox) and the docs. Newest first, grouped by date. Each line is one change in plain words and ends with the short commit hash. Dates are git author dates, so some merge or rebase commits show up on a different day than they landed on main, and lines inside a date follow the order of `git log` (not strictly by time). Work that is not on main yet is listed first, under Pending.

## Pending (not on main yet)

- Windows 11 builds: up to 60 minutes for Windows Update, and when the time is up with a restart pending, that restart is still made (20 more minutes to settle). Without it the next MSI setup of the build waited until it timed out.
- Proxmox pipeline: a command of more than 1000 characters to a FreeBSD guest goes over as a file in pieces. The guest agent's port there takes no line over about 1900 bytes; a longer one stopped the agent until the next reboot.
- (pending) Pipeline: a Windows 11 build installs what Windows Update offers before the plants, so a round no longer spends its first hour on the month's cumulative update. It waits until the installer is idle, TiWorker and TrustedInstaller are quiet for two minutes and no restart is pending (one restart when one is), at most 45 minutes over all boots; nothing is switched off and the template stays as it is. The build's phase says "waiting for Windows Update", its time limit grows by 45 minutes, and its build line gives the minutes it waited. Server builds do not wait.
- (pending) Engine: a build started by the guest agent gives the commands it runs a home folder (`HOME=/root`) when none is set. A package whose set-up script asks for it failed to install, and the build stopped.
- (pending) Pipeline: a practice VM on a slow disk gets up to 4 minutes per try, instead of 1, to take the Defender exclusion of the scoring engine's own file.
- (pending) Pipeline: Windows practice VMs exclude the scoring engine's own file from Defender, at the end of a build and right after a round's revert. Defender took it for malware in about one round in ten, and those rounds had no score.
- (pending) Pipeline: a job script that the Windows guest agent still holds open no longer blocks the next try. Every write gets a new file name, and the cleanup before a job stops only when the last job's output is in use. A round lost its fixes step to "being used by another process".
- (pending) Pipeline: a round whose start step was cut off can no longer be scored by mistake. The VM record still named the round before it, whose time was long over, so the next step wrote a false score without running the scripts. `Invoke-PveRun`, `Complete-PveRun` and the Linux ones now refuse when a newer round folder exists, when the round has its row, or when the last start did not finish.
- (pending) Engine: on FreeBSD the engine can change files that ship with the `schg` flag (`login`, `su`, `passwd` and a few more). It clears the flag, makes the change and sets the flag again. Such a build stopped with "operation not permitted".
- (pending) Audit check: a Windows audit whose findings list folds repeats into one line with a count is no longer called incomplete. The check now compares the counts in the list with the total the audit prints.
- (pending) Engine: a Linux service that has only an init script (no unit file) is seen as running under systemd and can be stopped. It always counted as not running, so a build that must keep such a service failed its own state check.
- (pending) Pipeline: a failed or timed-out build keeps its whole build log in `lab/proxmox/build-failures/` (git-ignored). The message only said "see above", and the log went with the VM.
- (pending) Pipeline: the student's job on FreeBSD always finds `sudo` and `python3` in `/usr/local/bin`. When it started with the bare PATH `/usr/bin:/bin`, the audits and paste 2 stopped with "command not found". The missing folders are now added after the PATH it is given.
- (pending) New `lab/proxmox/bf`: one command for every action of the practice pipeline (build, round, score, void, replay, delete, limits, takeover, update, publish, backups), for a person, a script or any AI tool. It calls the functions of `pve.ps1` and `pvel.ps1` and writes the same files. Text or `--json`, fixed exit codes, `--dry-run`, steps that go on after an ssh drop, one owner per side. The rules (what may be deleted, slots, disk per side, nothing shown before the score, archive tag and no force push) are in the tool. Docs: `docs/BF-QUICKSTART.md`, `docs/BF-AGENTS.md`, `docs/BF-INVENTORY.md`.
- (pending) `bf` after review: a step sent over ssh carries an id, so a lost connection cannot run it twice; a start that failed can only be started again or voided, never scored, and a round gets one row; the name `claude` belongs to the agent in tmux session `pipeline` alone; `template finish` needs a free slot; a PowerShell that cannot be read stops new steps; exit codes 2 to 6 always mean that nothing was changed; a damaged record no longer stops the other commands.
- (pending) `bf publish` reads git's objects as bytes and refuses what it cannot check: binaries, archives, UTF-16, submodules, shallow clones. It also checks file names, authors and committers, needs the blind names of both sides, and compares the texts of the toolkit with the questions of the blind scenarios.
- (pending) Linux practice builds refresh apt's package lists before the build. The Mint 21 template's lists had aged past what the mirror still serves, so any scenario that installed a package failed to build. A failed refresh is a warning in the build log, not a build failure.
- (pending) Engine: a scenario can plant mail for a user it creates on FreeBSD. `pw useradd -m` leaves an empty `/var/mail/<user>`, and the build stopped with "already exists; refusing to overwrite it". Only an empty mailbox is replaced.
- (pending) Pipeline: `results.ndjson` records the toolkit a round really played: the commit id from the archive the guest unpacked, a hash over every file right before paste 2, and whether an overlay changed any (`toolkitCommit`, `toolkitHash`, `toolkitSource`, `overlay`, `overlayFiles`). Before, `scriptsCommit` on Windows was the host's own checkout. `tools/toolkit-hash.sh` gives the hash of any commit.
- (pending) Pipeline: each row says whether it is a first pass, a replay or held-out (`roundKind`, `firstPass`, `replay`, `heldOut`). `Set-PveHeldOut <scenario>` marks a scenario before it is played; its rounds then record totals only, and the debug view and answer key are not fetched.
- (pending) New `lab/proxmox/tools/misses.py`: missed checks by type, platform and time, first passes only, without ids, titles or answers. Old rows are read too, from their saved debug view.
- (pending) Pipeline: the deep read-only audit (`Full-Audit.ps1`, `recon.sh --deep`, `full-audit.sh`) must run to the end in every round and replay. The host checks it against the sections in the script the guest ran, runs it once more if the clock allows, and the row records `auditComplete` and `audit` (sections run, expected, missing, failed; seconds; P1/P2/P3 counts). A round without a complete audit is named and left out of `misses.py`. A Windows round no longer stops when the audit's text cannot be fetched.
- (pending) Pipeline: a round whose scoring program is lost (for example quarantined by Defender) ends within about 3 minutes as void, on both sides: a row with `void: true`, the reason, the service and file state and, on Windows, whether Defender logged a detection on it, but no score. Before, `Complete-PveRun` waited up to 45 minutes and recorded nothing. A short loss of contact is tolerated as before.
- (pending) New `lab/proxmox/tools/audit.py`: after scoring, every missed and fixed check is matched to the audit's text as flagged, shown, not shown or unsure (`auditCoverage` in the row, details in the private round folder; not for held-out rounds). `misses.py` shows this per platform and over time, with the categories the audit is blind to. `audit.py backfill` does it for older rounds in a separate file.
- (pending) New `lab/proxmox/tools/backup/`: hourly copies of the results, round folders, blind scenarios and unpushed git work of the pipeline hosts to a Windows machine, checked, with versions, a visible failure and a restore command. Credentials are not copied.
- (pending) Linux builds switch the security repository off (`apt.security_repo`) and add a rogue one after every other check is planted. A package planted later could not be installed when its libraries were already there in the security version (samba on Debian 13), and the build failed.
- (pending) New `tests/run-tests.sh`: every test of the repository with one command and one table, here or on another host over ssh, with the reason for each skip. It uses rootless podman or docker, and replaces nothing in CI. `test/docker/run.sh` starts systemd under podman too, and removes its container when it is stopped.
- (pending) Docs and `pve.example.json`: the pool limits are 600 GB declared disk, 30 cores and 66 GB RAM for both pools together, with 3 Windows and 3 Linux VMs running at once.
- (pending) Pipeline: `results.ndjson` no longer logs `timeUp: true` for a round that ended early, on Windows and Linux. `Complete-PveRun` and `Complete-PveLinuxRun` end the round through `/review` and then read `time_up`, which is true for every ended round. They now record it from the settled report (before the end) or the round's deadline.
- (pending) Windows Server images: the build compiles the .NET libraries PowerShell uses when the clone's first boot left them uncompiled. Without it an image from a fast build started PowerShell in 1.4 s instead of 0.2-0.4 s, and one scoring pass took minutes.
- (pending) Engine: a check that cannot read the machine (a domain controller still starting, a PowerShell or schtasks that timed out) keeps its last state. 18 check types took "no answer" for "gone" and gave or took points, among them guest account, prohibited and required services, shares, scheduled tasks, Run keys, WMI, BITS, folder permissions, root certificates, UID 0 accounts and authorized_keys. A test now runs every check type against a machine that answers nothing.
- (pending) Pipeline: only blind scenarios are built and played (Colby's rule). `New-PvePracticeVm(s)` and `New-PveLinuxPracticeVm(s)` refuse a scenario that is in the public `scenarios/` folder before anything is uploaded or cloned; a batch with one public scenario is refused whole. `-AllowPublic` or `"allowPublicScenarios": true` in `pve.json` turns it off for engine and build tests.
- (pending) Branch `feat/ps-worker`, pipeline: a Windows build whose scenario needs an old installer that is missing from `installers/` stops before it makes a VM, instead of failing late in the build after a clone and two boots. New `bluefire validate --installers DIR` (exit 3 when one is missing, names on stderr); the pipeline's own message gives no names.
- (pending) Branch `feat/ps-worker`, engine: a Windows build (and `bluefire selftest`) sends its PowerShell scripts to one long-lived powershell.exe instead of starting one per script. Each start cost 1 to 5 s on a practice VM and a build runs a few hundred scripts, so this should cut minutes off every Windows image. Each script still runs in its own scope with the old preferences (set globally while it runs, for CDXML cmdlets), errors and exit rule, and with NUL as stdin; scripts that can `exit` or that change Defender's settings still get their own process, a hung script times out and the next gets a fresh worker, and the scoring engine never uses it. `BF_PS_WORKER=0` turns it off. User-rights temp files are now named per script, not per process. See D47.

- Linux practice rounds press Start before the audit again, as Windows rounds do and as in a real round: the audit and writing config.conf count against `roundMinutes`. For a few days (faf1272) Start was pressed only when the apply began, after a round froze at 0. Its audit had taken 2 minutes; the time went by before the apply was started. Paste 1 prints the time left.

- A BITS persistence plant sets its notify command through one `cmd /c` line. bitsadmin re-reads that raw line, and a split PowerShell argument list is "Invalid number of arguments", which was failing the whole build. A prohibited program with no installer in `msi_cache` is planted as an inert Add/Remove entry (`bf-stub-`) instead of failing the build. The player still removes it by display name.

- (pending) Branch `lab-snapshot`: the data watch.ps1 shows now comes from `Get-BfLabSnapshot` (new `lab/proxmox/snapshot.ps1`, plain JSON-ready objects) and watch.ps1 only draws it; new `lab/proxmox/push.ps1` posts that snapshot (plus each VM's Proxmox snapshots) to the web dashboard every 60 s (`-Once`, `-DryRun`). Also: `lab/local/local.ps1` no longer crashes on a PC without a D: drive (`BF_VMROOT` first, then D: only if it exists, else `~/BluefireVMs`), and `Invoke-Pve`'s network retries can be shortened with `$PveRetries` (push.ps1 uses 2, so a Tailscale outage shows on the dashboard instead of blocking for ~10 min). The snapshot and watch.ps1 now cover both practice pools (the Windows pool and colby-linux, or pve.json `pools`), one meter line per pool, and each VM says which pool it is in. The snapshot also carries `cluster`: every node, every VM the token can see on any node or pool, and the storages, like the Proxmox tree. After review: `push.ps1 -NoGuest` never starts the guest-agent exec probe (for a read-only token), the pushed results keep scores only (no misses, no seed), DASH_URL must be on https://dash.atlhosting.com/, and loading local.ps1 no longer creates the ISO folder (made on first use). `BF_RESULTS` moves results.ndjson to a writable path (the bf-push service's code dir is read-only), and stage/step read from a guest are cut to 64 printable characters.
- (pending) `lab-snapshot`: the dashboard can show build progress, round step and live score again without guest-agent exec. The build and the engine now write an answer-free `status.json` (stage, check counts, score totals; never a check ID or answer) in the engine data directory, the launchers write `{"stage":"failed"}`, and the round loop writes the running step to `bf-loop/step`. `push.ps1 -NoGuest -StatusFile` reads those two files with `agent/file-read`, which needs `VM.GuestAgent.FileRead` on the practice pools; it sends no log lines. Only VMs built from this commit have the files. Decision, privilege and its cost: `lab/proxmox/STATUS.md`, D44.
- (pending) Branch `feat/answer-review`: a review page on every image (`http://127.0.0.1:8640/review`). It ends the round for good (the score freezes, the coach sees an "answers revealed" notice, and neither a restart nor a deleted state file reopens it) and only then shows every check's result and the answer key, which the build now seals onto the image (`--no-review` leaves it off). The README tells players about it. The answer-key goldens in the repo are now hashes, so the public repo no longer carries the answers. See D43.
- (pending) Branch `blind-2` on origin at `9c7e879`, on top of `blind-1`, no PR yet. Five more blind scenarios: winserver2022-moorland-hard, windows11-saltmarsh-hard, debian12-tannery-hard, mint21-orchard-hard and freebsd15-lantern-hard. Not played yet; the hosts must not read their yaml, goldens or diff before the first pass is scored.
- (pending) Branch `blind-1` on origin, no PR yet. Five new blind scenarios: winserver2022-harbour-hard, windows11-vellum-hard, debian12-larkspur-hard, mint21-ledger-hard and freebsd15-skyline-hard, with the engine support, check kinds, fixtures, tests, README/key goldens and regenerated schema and check docs they need. `0b48042`
- (pending) `blind-1`: the two Linux scenarios got their config file ordering fixed (debian12-larkspur-hard, mint21-ledger-hard). `b61b80b`
- (pending) `blind-1`: two freebsd15-skyline-hard checks matched the stock config and were fixed; a new test checks that every line-backdoor check passes once its plant is undone. `b88830f`
- (pending) `blind-1`, internal/host: a new `xattr` policy store (extended attributes) on Linux and FreeBSD; on Windows a `dcsync` store (replication rights on the domain, for DCSync), a `gpobump` step that makes a domain policy apply a changed Registry.pol, and hidden logon tasks whose action is a COM handler. The fake hosts learned the matching files, services and commands (logger, ss, last, sockstat, newaliases). Part of `0b48042`.
- The `blind-1` scenarios are for blind testing: the hosts running them must not read their yaml. Do not copy `scenarios/*-hard.yaml` from this branch onto a practice VM.

## 2026-12-22

- Fetching the answer key after a round waits up to 600 s instead of 180 s, because ending the round runs one last full scoring pass (minutes on a domain controller, the same as `/debug`). The hand-off drops the "stop writing answer keys" item, done in PR #19, and notes that `blind-2` in the private repo now has `main` merged in. `126d56e`, `2108cc8`
- Engine: the build's sanity pass (every check must start failed) runs as one scoring pass, so each distinct Windows query runs once instead of once per check (1 to 3 minutes per Windows build). A new `EndPass` turns the query cache off again before the build goes back to changing the system. `a0b9545`
- Pipeline correctness: a round ends (`/review`) before the debug view is opened, and the row records that final score, not one from before the last pass. A failed report read while settling keeps the last good report instead of logging an empty score. Linux rounds retry the Start press and refuse to apply on an unstarted round, record run-all.sh's exit status (`runExit`), and stop if the toolkit never arrived. A Windows job whose scheduled task never started is an error, not an empty result. Scenario CDs are always re-sent (a stale one from a failed attempt had the wrong passphrase), a failed clone deletes its CD, and the VM state is saved before the config step. Destructive steps check that the VM id still names this VM in this pool, and pve.json must name colby-pool or colby-linux. Proxmox calls time out after 120 s (only GETs are retried). State files are written then renamed. FreeBSD rounds ship the package cache, and a failed toolkit copy fails the call. Every host view of a build log (build progress, `Watch-PveVm`, `Watch-PveLinuxVm`, the dashboard tail) drops the lines that name a check, including sanity-pass and inject failures. A Linux job start that finds an older job of the same tag still running fails instead of collecting the old output. A Windows job counts as never started only after 45 s, and its waiting script is removed so it cannot run unwatched. A clone POST that timed out but made the VM leaves a failed state file for `Remove-PveVm`. A freshly cloned VM missing from `/cluster/resources` is waited for, not treated as gone. Images built before the review page record their row as before, with the round left open. `7c05299`
- Speed: settling presses "Score now" and stops after two unchanged passes (Windows 3 min, Linux 2 min, was 6 and 4 of idle waiting; a failed background-window probe never counts as "none"). The Linux audit and recon run side by side. Builds start bf-launch right after each reboot instead of up to 4 min later. Windows images copy the installers only when the scenario uses `msi_cache`. Faster polls: guest commands, job waits, engine ready, build progress, VM stop and agent start. A hung first boot is retried after 8 min, not 15. Batch builds wait for room under the pool's running-VM cap (counting rounds and failed builds left running) instead of being refused, and keep a blind tree's `$RepoDir`/`$BfExe` (Linux scenario lookup now follows `$RepoDir` too). A slow first boot gets 15 min on the retry. The dashboard probes each guest at most every 20 s. `7c05299`

## 2026-12-17

- Collecting a finished Windows guest job no longer fails when the job has already deleted its step file. That error was aborting every paste 1 right after the forensics report.

- Practice rounds have a set length: `roundMinutes` in `pve.json`, 150 by default (a real round is 240; 0 keeps each scenario's own limit). Builds write it into the image as `time_limit`, and every host step (forensics, audit, recon, the hardening run, settling) waits only for what is left of the engine's clock instead of its own fixed timeout. At the limit the engine freezes the score; the host collects what is there and records it, with `timeLimit` and `timeUp` in `results.ndjson`.
- A Linux practice build stops PackageKit for that boot and waits up to 120 seconds for the dpkg lock, so a package install during the build is not failed by a lock the desktop still holds.
- Creating a user whose group the OS already ships uses that group instead of asking useradd to create it again.
- A practice round runs the full audit and waits for it: Windows runs Full-Audit.ps1, Linux runs `recon.sh --deep`, FreeBSD runs `full-audit.sh`, each allowed up to two hours. The short audit was finishing a round in well under half an hour.

## 2026-12-16

**Answer key after the round**

- Practice builds no longer write `coach-keys/` before a round. After the score is recorded, the host ends the round on the image and saves the key from `/review/key`.

**Untracked pve.json (Ian's decision)**

- `lab/proxmox/pve.json` is no longer tracked: each pipeline host keeps its own copy, made from `pve.example.json` (Windows) or `pve-linux.example.json` (Linux/FreeBSD). Copy your `pve.json` aside before pulling this, and put it back afterwards. pve.ps1 says what to do when the file is missing.

PR #6 (Linux pipeline) was merged on 2026-12-15; its commits carry dates on both days.

**Windows host and runbook (PRs #8 and #9, merged later the same day)**

- Defender cmdlets (Set-MpPreference and the exclusion cmdlets) are retried up to 4 times, 15 s apart, while the Defender service restarts; a platform update mid-build used to fail the build. `6149eff`
- The `win.bits_job` notify command has its inner quotes escaped as `\"` for bitsadmin; Windows PowerShell 5.1 passed them bare, so a job name with spaces split the script path and the build failed. `ab9baa5`
- Added the Windows pipeline host runbook (`lab/proxmox/RUNBOOK-WINDOWS-HOST.md`) and its helper scripts in `lab/proxmox/tools/`. `36dd0d0`

**Docs**

- `pve.ps1`: the toolkit checkout path and the toolkit branch zip are now set by `BF_CPREPO` and `BF_CPZIP` (defaults unchanged); the unpacked folder name is derived from the zip URL. (pending, docs PR)
- Agent hand-off: added AGENTS.md (rules, commands, do-not-commit list), CHANGELOG.md, one pipeline runbook (`lab/proxmox/RUNBOOK.md`, replacing PVE.md, PVE-LINUX.md and HANDOFF.md, which are now pointers), and `docs/HANDOFF-TO-NEW-AGENT.md`. Fixed stale counts and lists in README, CONTRIBUTING, TODO, DESIGN, DECISIONS, NEW_CHECK and TESTING (29 scenarios, 121 check kinds, FreeBSD, Windows 11 and Server 2022 verified in practice rounds). (pending, docs PR)
- `.gitignore` now covers `lab/proxmox/vms`, `rounds`, `results.ndjson`, `pve.json`, `practice-vms.json`, coach keys, installers and logs; `pve.example.json` and `pve-linux.example.json` show the config shape. `pve.json` was committed earlier and is still tracked (see the hand-off doc).
- Pipeline scripts no longer carry an example IP address, a node name default or a Claude-skill reference in messages (`pve.ps1`, `pvel.ps1`, `pve-screen.py`). (pending, docs PR)

**Engine**

- Build modules can now re-plant evidence after the final cleanup (`check.AfterCleanup`); the event-log forensics check uses it because the cleanup cleared the Application log and took the planted event with it. Also fixes the WinRM policy value name in relay-hard. `3f4cddc`
- A scoring pass now reads forensics questions (checks named in an `after`) last. `8aa160c`

**Check kinds**

- New `win.bits_job`: a BITS job retries a download from a closed local port and runs an inert script as its notify command; it scores when the job is removed. `81722f8`
- Harder Windows kinds: forensics.ads, forensics.eventlog, win.unquoted_service_path, win.service_permissions, win.ps_profile, win.root_cert, win.ad_spn, win.ad_adminsdholder, and an unconstrained-delegation flag for win.ad_account. The fake host learned sc sdset/sdshow, certutil and eventcreate. `c8705a8`
- New FreeBSD kinds: rc.conf, loader.conf, periodic, pf, doas, kld and chflags. `110800c`
- Existing Unix-generic kinds now work on FreeBSD too. `48bfd5a`
- Left the Linux and Windows answer-key text as it was after the FreeBSD kinds. `7bddd09`

**Scenarios**

- New windows11-survey-hard: a surveyors' workstation with a force-installed browser extension, Office macro policies, Winlogon Shell persistence, a machine-wide PowerShell profile, a rogue root CA, a weak service DACL and an unquoted service path. `5a53be9`
- survey-hard: Chrome is required by the README, so it is installed and scored; the Chrome DevTools check was replaced by Edge SmartScreen turned off by policy. `efcf011`
- New winserver2022-dc2-hard: a water-board domain controller with a Kerberoastable user, unconstrained delegation, an AdminSDHolder backdoor, a weak service DACL, an unquoted service path, a PowerShell profile and a rogue root CA. `27846da`
- relay-hard: plant a maximum password age of 999, not 0, because secedit refuses 0. `04293f0`
- New winserver2022-relay-hard: a freight relay server with registry-only persistence and hardening traps (Winlogon Userinit, netsh helper, AppInit/AppCert DLLs, SilentProcessExit, Defender exclusion, WinRM/RDP/NTLM settings); forensics answers live only in the registry. `da53aeb`
- relay-hard: added a BITS persistence job. `90662ff`
- New freebsd15-easy, with README and key goldens and an end-to-end test. `d42cde3`

**Proxmox pipeline**

- Round start on FreeBSD: call python3 by full path, because the guest agent's PATH lacks /usr/local/bin. `261f3f6`
- Windows 11 guests: a command is run again (up to 3 tries) when the guest agent forgot it, and file writes retry while the agent is briefly down; two Win11 round starts had failed on this. `33cf4a3`
- The student's scheduled task can now be created on a VM that was already hardened once (a Lsa credential setting is lowered while the task is made, then restored). `e775ccd`
- Round start retries the report fetch up to 5 times when the guest agent drops out for a moment; before, a round could end without its report with the VM still marked ready. `dd3920a`
- Domain controller relaunch writes the password to a new temp file name each try, so a stuck open file no longer causes dozens of failed retries. `3d45840`
- Round start waits up to 40 minutes for the forensics report job (was 20) on the busy shared node. `3690b9b`
- Round start reverts and boots a second time when the first boot after the snapshot revert hangs. `d54631f`
- Domain controller builds now finish: after the promotion reboot the host re-registers the launch task as the domain student and adds it to Domain Admins. `233bece`
- Linux rounds on FreeBSD: the toolkit comes by CD and the guest writes files in pieces under 1.2 KB. `a62d783`
- Linux rounds on FreeBSD: student jobs run through daemon(8), engine calls use fetch and python, and the toolkit sits in a freebsd/ folder. `1d9d15b`
- Linux pipeline: FreeBSD practice VMs (FreeBSD tools CD, build probe, launcher kick). `6cad344`
- Linux rounds: paste 2 copies the toolkit branch again, so fixes made after paste 1 are played. `226f93d`
- Linux rounds: the askpass helper lives in ~/.cache because Debian mounts /run noexec. `927b0bc`
- Linux rounds: the Forensics Questions are answered automatically before the hardening run. `c3be845`
- Linux rounds: paste 1 runs recon.sh and saves recon.txt. `2e1b6d5`
- Linux pipeline: FreeBSD 15 template (bsdinstall, UFS, Xfce and LightDM) and a fix to the cpBranch lookup. `32ae615`

**Windows host**

- BITS jobs are created and removed as SYSTEM through a one-shot scheduled task, because BITS refuses jobs for an account with no interactive logon (the build runs as a batch task). `25f2319`

**Linux/FreeBSD**

- host: run dconf directly as the user instead of through runuser and env. `8101040`
- Makefile `freebsd` target, FreeBSD tools-CD build script and docs. `77f3377`

## 2026-12-15

PR #6 merged (Linux pipeline: Linux and FreeBSD practice VMs on the Proxmox pipeline).

**Docs/CI**

- gofmt applied to the six files the CI format check flagged (also unformatted on main). `f39d1cd`, `11f944e`

**Scenarios**

- Scenario format gains a `freebsd` target, pf and ipfw firewalls, and a pkg cache. `6588429`

**Proxmox pipeline**

- A build counts as failed for a missing launch task only after 3 probes in a row; one missed probe during the rename reboot had failed a Win11 build that then finished. `e3a29f5`
- Linux rounds get a local toolkit branch through the guest agent and a private scenario folder. `88eb7c2`
- Linux pipeline: console screenshots, Ubuntu 24.04 reboot handling, student jobs under /run. `f8a958f`
- Linux pipeline: fixes found by the first template build and round on the cluster. `c7d8e4e`
- Linux practice VMs (pvel.ps1) run on the same pipeline as the Windows ones. `4940217`

**Linux/FreeBSD**

- host: FreeBSD 15 implementation and a fake FreeBSD host. `c44ff2b`

## 2026-12-14

Start-gate branch merged: domain controller scenarios, real forensics files, Chrome by default.

- Domain controller scenarios, real forensics files, and Chrome installed by default. `ebf7208`

## 2026-12-11

The start-gate branch was merged into linux-host (one conflict in lab/proxmox/pve.json).

**Engine**

- Feature checks read Win32_OptionalFeature (seconds) and fall back to DISM; Get-WindowsOptionalFeature took 164 s after removals pending a reboot and left no-telnet and no-tftp unknown. `5002f06`
- A feature enable falls back once to dism.exe /enable-feature /all when the cmdlet fails or times out. `f42f08f`

**Windows host**

- Tools CD: Windows Update is paused only while bluefire builds, because a cumulative update installed mid-build pended a reboot and broke later feature injects. Start values are restored on every exit path. `ee8655c`
- Tools CD: Defender excludes the build folder and process only while bluefire builds, because its cloud scan killed new builds. Removed on every exit path. `dd57fbe`

**Proxmox pipeline**

- Round settle waits until every background window but the Defender scan has finished; the report fetch tolerates notepad closing itself. `57790f8`
- Collected cp-log and CP-Errors are plain text (PowerShell 5.1 Get-Content -Raw had serialized extra properties). `dc873d4`
- Result collection allows 10 minutes, since the coach debug view runs a full scoring pass. `a010fb6`

## 2026-12-10

**Engine**

- Windows: starting a service first allows its disabled dependencies (Server 2022 upnphost needs SSDPSRV). `a2792d7`
- Installer lookup ignores spaces and punctuation (Google Chrome, FileZilla Server). `5be92b0`

**Scenarios**

- 12 new hard Windows scenarios (9 Server 2022, 3 Windows 11) with doc goldens; the fake host knows the new old-version installers. `5be92b0`
- Win11 design: plant Defender real-time off through the policy registry value, since the normal setting does not plant on Windows 11. `1041da9`
- Nmap is planted as a portable archive in Downloads, not an install; the free installer runs Npcap's, which cannot install silently (a build hung 20 minutes). `e8f5b5d`

**Proxmox pipeline**

- The practice-round pipeline: templates, parallel builds checked through the guest agent, automated rounds (start gate, pastes run as the student, score and misses to results.ndjson) and a live dashboard. `dd8e77c`
- The pool runs 3 VMs at once, 6 cores and 16 GB each; watch shows running x/3. `876ffae`
- Pool caps are 500 GB declared disk, 14 cores and 56 GB RAM, kept in pve.json; watch shows pool use and real storage space. `dc70406`
- Watch: rounds played by another host are logged to results.ndjson when they end and marked "other host". `205fb80`
- A student job whose wrapper died stops the wait instead of hanging; results use the main run's cp-log. `9b498b0`
- Exec-status polling rides out a guest agent that drops for a moment. `5af16ae`
- Invoke-PveRun accepts a config already in the round folder. `53dcd81`
- Wait-PveStudentJob: fixed a PowerShell syntax error (try used inside parentheses). `c3987d7`
- Watch: no flicker; each frame is one ANSI write, cut to the window height, and the cursor is restored on Ctrl+C. `517dae0`
- Watch: live countdown and update time on the top line; guest-agent checks run in background threads, so a refresh takes under a second instead of 9. `1f22175`
- Watch: VMs grouped by activity (rounds, building, running, off), one block per VM with scenario and owner. `548ae82`
- Watch: pool cores show 0, not blank, when nothing runs. `a65be1d`
- Watch: shows build and round details for VMs made by another machine's pipeline. `ebe8f3a`
- Watch relaunches itself in PowerShell 7 from 5.1; scripts are saved with a BOM so 5.1 reads them. `cbf5feb`
- Watch: shows the host side of a round (reverting, waiting for the engine, CP-Run, settling) and how long each step took. `656fd76`
- An unresponsive guest agent during CP-Run now means "not done yet", not a failed round. `b50e89e`
- The Proxmox pipeline can run on a Linux host (paths overridable, xorriso for ISOs, host binary selection). `4c7e179`

**Docs/CI**

- PVE.md: templates are fresh installs on the cluster, not vmdk imports. `8648241`

## 2026-12-08

Branches feat/win-backdoor-svc, feat/win-backdoor-net, feat/win-notify, feat/round-mechanics and feat/tamper-portable were merged into feat/start-gate.

**Engine**

- Time-limit the check commands so a hung one cannot freeze scoring. `f20f2f1`
- Serve the last report without waiting for a scoring pass. `dc30e33`
- A slow scoring pass is no longer read as a stopped engine. `4975542`
- Start gate: the round clock is held until Start round is pressed. `1476380`
- Round mechanics: time_limit is enforced (score freeze and warnings), team_id modes, report polish. `5f386a1`
- Tamper detection tolerates legitimate clock steps, copies and Fast Startup. `deecfe9`
- An unreadable policy value is scored Unknown instead of not fixed. `b8ca8c7`

**Check kinds**

- New `program.outdated` check for Windows targets. `58d63b6`
- New inert backdoor checks `win.renamed_tool` and `win.listener`. `bf964d4`
- New inert backdoor checks `win.service_backdoor` and `win.ifeo_debugger`. `b5aad12`
- Listener check uses one generic port query; a failed read is Unknown. `4a0ba35`

**Scenarios**

- Four new -hard Windows scenarios with doc goldens; goldens kept LF so the docs test passes on Windows. `6650cd4`

**Windows host**

- Answer each system query once per scoring pass. `c4741ab`
- Find msi_cache installers case-insensitively. `720e2e8`
- Toast notification with sound in the logged-on user's session, with msg.exe as fallback. `ef3b4f5`
- Fake Windows host: programs match by display name, like the real host. `ab56f6b`

**Docs/CI**

- README scenarios and Windows toast, decision D39, TODO ticks, TESTING note. `a446ec9`
- Regenerated schema and check docs for team_id and team_format. `b961c04`
- TODO: solo practice is the default; team ID and multi-image rounds are opt-in. `c3febfb`
- TODO: realism roadmap (round mechanics, lived-in images, more Windows and Server vulnerability and forensics types). `f0716bf`
- TODO: Windows app updates, random apps and games, inert malicious files and backdoors. `116c52f`

## 2026-11-28

- Full check catalog, Windows support, builder UI, scoreboard and coverage. `3babc4a`
- Windows service fixes: wait for a service to settle before stopping it, fix uninstall command quoting, register the service without stray quotes and report start failures, set the engine folder ACL on folders only. `e0087d3`, `e597ced`, `a67e3a7`, `9469f46`
- CI runs the full Windows image build end to end; the Windows e2e now scans data files, not the engine binary, for plaintext check definitions; docs record the Windows Server 2022 selftest and image build passing. `9148c97`, `a2dffda`, `95003fa`, `21671a0`

## 2026-11-27

- M1: schema, validator, plan, engine, report and the first checks. `1447036`

## How to add an entry

- Add a line under today's date in the same commit as the change. Create the date heading if it is not there; the newest date goes on top.
- One line, plain words: what changed and why it matters.
- The short hash goes in after the merge. Before that, use the PR number.
- Unmerged work goes in "Pending (not on main yet)" and is marked "(pending)". Move it into the dated history when it merges.
- Never put IP addresses, host names, token ids, passwords or competition data in an entry. Say "the cluster" or "the node".
- Do not mention AI tools and do not add co-author lines.
