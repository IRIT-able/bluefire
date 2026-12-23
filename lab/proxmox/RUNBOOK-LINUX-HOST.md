# Runbook: the Linux practice-round host (Debian, Mint, FreeBSD on Proxmox)

This runbook is for whoever runs the Linux side of the Bluefire practice pipeline, person or agent. It is
self-contained: following it on a fresh machine produces templates, practice VMs, played rounds and logged results.
`PVE-LINUX.md` is the shorter reference for `pvel.ps1`; `PVE.md` covers the Windows side, which shares the API layer.

Nothing secret belongs in this file or anywhere in git: no host addresses, token IDs, token secrets or passwords.

---

## 1. What the pipeline does

1. A scenario (`scenarios/*.yaml`) describes a practice image: a README story, planted vulnerabilities, forensics
   questions and the checks that score them.
2. `pvel.ps1` clones an OS template on Proxmox, boots it with two CDs (Bluefire tools + the scenario), and the guest
   runs `bluefire build --apply`. The result is snapshotted as `practice`.
3. A **round** reverts to `practice`, starts the scoring engine, and plays the image like a competitor:
   - **paste 1**: download the hardening toolkit (cp-linux-hardening), run its read-only forensics report, audit and
     recon;
   - **write `config.conf`** from the README, the forensics report and the audit (section 5);
   - **paste 2**: answer the forensics questions automatically and apply every module unattended.
4. The score, run time, errors and missed checks go to `lab/proxmox/results.ndjson`. Each miss is traced to a cause,
   the toolkit is fixed (never the scenario), and the round is replayed.

Repositories:
- **bluefire** (scenarios, engine, `lab/proxmox/*`).
- **cp-linux-hardening** (the toolkit under test). Debian/Mint scripts are at the top level, the FreeBSD tree is under
  `freebsd/`, and `forensics-answer.py` serves both.

---

## 2. Controller machine from scratch

The controller is any Linux machine that reaches the Proxmox API on port 8006; the current one is Ubuntu 24.04.

### Packages

```sh
sudo apt-get install -y git make xorriso openssl curl python3 python3-cryptography
# PowerShell 7: Microsoft's package repository for your distribution, then
sudo apt-get install -y powershell
# Go: the version in bluefire's go.mod or newer, from go.dev/dl, unpacked to /usr/local/go; add /usr/local/go/bin to PATH
```

Check: `pwsh --version`, `go version`, `xorriso -version`, `make --version`.

### Checkouts

```sh
git clone https://github.com/IRIT-able/bluefire.git ~/bluefire
git clone https://github.com/IRIT-able/cp-linux-hardening.git ~/cp-linux-hardening
cd ~/bluefire && make build        # dist/linux, dist/windows, dist/freebsd: run again after every branch switch
```

`make build` matters. Practice VM builds validate the scenario with `dist/linux/bluefire`, and the tools CD carries
the `dist/` binaries. A stale `dist/` fails validation or plants a different version (this happened: a build failed
until `make build` was re-run). `make dist` does not rebuild them.

### Credentials and private files (never in git)

| What | Where | Notes |
|---|---|---|
| Proxmox API token | `~/.config/bluefire/pve.env`, mode 600: `PVE_HOST=`, `PVE_TOKEN_ID=user@realm!name`, `PVE_TOKEN_SECRET=` | Loaded into every shell: `set -a; [ -f ~/.config/bluefire/pve.env ] && . ~/.config/bluefire/pve.env; set +a` in `~/.profile` and `~/.bashrc`. Never print the secret. |
| Student password | `lab/practice-vms.json` (`{"studentPassword": "..."}`), mode 600 | Same password as the Windows templates. Never echo it. |
| Cluster settings | `lab/proxmox/pve.json` | Keys: `node, pool, storage, isoStorage, net, memoryMB, cores, runningLimit, coreLimit, ramLimitGB, diskLimitGB, fullClone, templates{os: vmid}, newTemplates, virtioIso, cpBranch, cpBranchBsd`. Local edits are never committed. |
| Vendor ISOs | `~/bfl-iso/` (or `$env:BFL_ISODIR`) | sha256-checked against the vendor's SHA256SUMS before use. |
| Offline .deb cache | `debs/` | git-excluded |
| Round folders, coach keys, VM state | `lab/proxmox/rounds/`, `coach-keys/`, `lab/proxmox/vms/` | They contain answers: never commit them. |

The repositories are public. Do not commit image-specific configs, forensics answers, round folders, coach keys,
`practice-vms.json`, `pve.json` edits, ISOs, installers or compiled files (`__pycache__`, `*.pyc`). Run
`git status --short` before every commit.

### Cluster rules (the hookscript enforces some; respect all of them)

- Touch only VMs in the Linux pool (`colby-linux`). The Windows side has its own pool.
- At most **3 Linux VMs running** at once, 6 GB and 4 cores each. A FreeBSD VM counts as a Linux slot.
- Name everything this side creates on storage `bfl-*`. `bf-*` belongs to the Windows side; never delete it.
- Delete a storage volume only if you recorded creating it (`lab/proxmox/bfl-volumes.ndjson`, via
  `Remove-PveLinuxVolumes`), never by name pattern.
- Remove each practice VM once its round, and any replays, are finished.

Load the functions in PowerShell 7:

```powershell
cd ~/bluefire; . ./lab/proxmox/pvel.ps1
```

---

## 3. Templates and ISOs (once per OS)

| OS key | Vendor ISO | Install method | Desktop |
|---|---|---|---|
| `debian12` | `debian-12.x-amd64-netinst.iso` | d-i preseed (`linux/debian.preseed`) | GNOME |
| `mint213` | `linuxmint-21.3-cinnamon-64bit.iso` | Ubiquity preseed (`linux/ubiquity.seed`) | Cinnamon |
| `mint22` | `linuxmint-22.x-cinnamon-64bit.iso` | Ubiquity preseed | Cinnamon |
| `ubuntu2404` / `ubuntu2204` | Ubuntu desktop ISOs | autoinstall / Ubiquity | GNOME |
| `freebsd15` | `FreeBSD-15.2-RELEASE-amd64-disc1.iso` | bsdinstall script (`freebsd/installerconfig`), **UFS**, offline pkgbase | **Xfce** + LightDM |

The table in `$LinuxOs` (top of `pvel.ps1`) is the source of truth for file names.

1. Download the ISO and its SHA256SUMS from the vendor mirror into `~/bfl-iso/`, then check it with
   `sha256sum -c --ignore-missing`. For a Proxmox `download-url` instead, pass the checksum to the API.
2. `New-PveLinuxTemplate <os>` remasters the ISO with xorriso:
   - it adds the answer file, `/bf` and a boot entry that installs unattended (UEFI);
   - it uploads the result as `bfl-tplinst-<os>.iso`, which holds the password hash and is deleted once the
     template exists;
   - it creates VM `tplL-<os>` and boots it: l26 (FreeBSD: ostype `other`), q35 + OVMF, 4 cores / 6 GB, 25 GB qcow2.
3. The installer reboots into `bf-firstboot` (`linux/firstboot.sh`; FreeBSD: the installerconfig's first-boot part).
   It installs the guest agent and openssh, sets autologin for `student`, installs the `bf-launch` service, and
   powers off. FreeBSD's first boot also installs bash, sudo, Xorg, Xfce, LightDM and Firefox from packages.
4. `Complete-PveLinuxTemplate <os>` boots the VM once and checks it through the guest agent:
   - student is in sudo/wheel;
   - the launcher is present and autologin is set;
   - there are no extra accounts.
   It then empties `/etc/machine-id` (FreeBSD: `/etc/hostid`), drops the install CD and converts the VM to a
   template. Record its VMID in `pve.json` `templates`.
5. An install that stops on a screen has no guest agent yet. To see the screen:
   `python3 -I lab/proxmox/pve-screen.py <vmid> shot.png`.

Install times: Debian 12 about 30 min; Mint 40-60 min; FreeBSD about 30 min plus the first-boot package install.

---

## 4. Building practice VMs

```powershell
New-PveLinuxPracticeVm <scenario> -Seed <n> -Name bfl-<scenario>-<tag>    # one
New-PveLinuxPracticeVms <scenario>, <scenario>                            # several: as many at once as the pool has room for, the rest queue
Watch-PveLinuxVm <name>                     # tail of the guest's build log
Resume-PveLinuxPracticeVms <names>          # pick a build back up after the controller shell died
& ./lab/proxmox/watch.ps1                   # live dashboard (shared with the Windows side)
```

How a build runs:
1. A linked clone of the template gets two CDs:
   - **tools CD** `bfl-ptools-<hash>.iso` (label BFTOOLS): the `dist/` binaries plus `linux/run.sh` or
     `freebsd/run-freebsd.sh`;
   - **scenario CD** `bfl-scen-<name>.iso` (label BFSCEN): the scenario with `you: student`, `meta.env` and
     `pass.txt`. It holds the answers and is deleted after the build.
2. At boot, `bf-launch` runs `run.sh` / `run-freebsd.sh`: hostname, apt timers stopped for this boot, then
   `bluefire build scenario.yaml --seed N --apply`.
3. Bluefire's own build ends with a cleanup: shell histories, rotated logs and the journal are emptied. It then
   **plants forensics evidence again** (another user's history, a message in the system log).
4. run.sh removes only the launcher, the CD mounts and its own log. It must not touch histories, the journal or system
   logs (see failure F3).
5. The host accepts the build only when the launcher is gone and Bluefire, README.html and the Forensics Question
   files exist. It then shuts the VM down, removes the CDs and takes snapshot `practice`. The coach key is written to
   `coach-keys/<name>.key.html` (answers: never commit).

To build from a branch that is not on main (an unmerged scenario branch, local fixes), make a **local-only** branch
that merges what you need, check it out, run `make build`, then build. Do not switch branches while a build is
running: the build reads the scenario files and `dist/` from the working tree.

---

## 5. Playing a round

```powershell
Start-PveLinuxRound <name>
#   revert to 'practice', boot, press Start round, save README + forensics questions,
#   paste 1 as student: download the toolkit, forensics report, audit, and the deep audit (recon.sh --deep / full-audit.sh),
#   which must run to the end: checked, tried once more if the clock allows, and marked in the row if it still did not
#   -> lab/proxmox/rounds/<name>-<time>/ readme.txt, forensics-questions.txt, report.txt, audit.txt, recon.txt
# write config.conf and answers.json (below)
Invoke-PveLinuxRun <name> <config.conf> -Note '<what this run tests>'
#   paste 2 as student: config.conf, forensics-answer.py --apply, your answers.json, run-all.sh --apply; waits for the score to settle,
#   collects run.out, cp-log.txt, cp-errors.txt, score.json, debug.html, then appends results.ndjson
Complete-PveLinuxRun <name> [RunSec] [SettleMinutes] [Note]   # re-collect, e.g. after the wait timed out
#   'VOID round, not a score' = the scoring service was lost (RUNBOOK section 4): the row has no score; revert and play again
Remove-PveVm <name>                                           # takes the NAME, not the VMID
```

How the pastes run:
- Both pastes run as `student` through `sudo -A` (a one-time askpass helper), in a detached unit (FreeBSD: daemon),
  exactly as a competitor would.
- Paste 2 sends `APPLY` on stdin with `CP_ASSUME_YES=1`, and forces `ENABLE_LOCKOUT="yes"` and `FORENSICS_DONE="yes"`.

Which toolkit is used:
- By default the toolkit is GitHub `main` of cp-linux-hardening.
- To test unmerged fixes, set `cpBranch` (Debian/Mint) or `cpBranchBsd` (FreeBSD) in `pve.json`, or for one shell
  only `$env:BFL_CPBRANCH = '<branch>'`.
- The branch is then copied from the local checkout (`~/cp-linux-hardening`, or `$env:BFL_CPREPO`) into the VM, and
  its commit is recorded in results.ndjson.

`Invoke-PveLinuxRun` waits 75 minutes. That was only too short with `UPGRADE_MODE=full` on Mint, where 65-94 minutes
were seen.

**Upgrades are targeted by default.** An old Mint 21.3 image is about 600 packages behind `jammy-updates`, so
`apt-get full-upgrade` took 65-94 minutes: a new kernel, `linux-firmware` (about 316 MB), LibreOffice and Firefox,
downloaded and unpacked on a node shared with other VMs. CyberPatriot READMEs and scoring ask for specific programs to
be current, never a whole-distribution upgrade. So the toolkit's `UPGRADE_MODE` works like this:
- `targeted` (the default): `120-updates.sh` upgrades only the security-sensitive programs (browser, mail client,
  OpenSSH, sudo, bash, OpenSSL, polkit, the network servers), the README's `REQUIRED_PACKAGES`, and `UPGRADE_PACKAGES`.
  It uses `apt-get install --only-upgrade`, which takes minutes. Add any package the README says to keep up to date to
  `UPGRADE_PACKAGES`, and add `linux-generic` only when the kernel itself is named.
- `full`: the old full upgrade.
- `none`: report only.

The updates module runs last in any mode, so every scored fix lands first. None of the current Linux scenarios scores
package updates at all.

If the wait times out:
- check whether `run-all.sh` is still running in the guest;
- when it has exited, `Complete-PveLinuxRun <name> 0 4 '<note>'`.

### Writing config.conf

Write it only from what a competitor has:
- the README (`readme.txt`);
- the forensics questions and report (`forensics-questions.txt`, `report.txt`);
- the toolkit's read-only audit and recon (`audit.txt`, `recon.txt`).

Start from `config.conf.example` (FreeBSD: `freebsd/config.conf.example`) and set:

- **Accounts:**
  - `AUTHORIZED_ADMINS`, `AUTHORIZED_USERS`: exactly the README's lists.
  - `SET_PASSWORDS`: new passwords. Never let one contain the user name; pwquality's usercheck rejects it.
- **What the README requires:**
  - required services (`REQUIRED_SERVICES`) and their firewall ports (`UFW_ALLOW`; FreeBSD pf: `FW_ALLOW`);
  - required software (`REQUIRED_PACKAGES`, `INSTALL_PACKAGES`) and business folders whose files must stay
    (`MEDIA_KEEP_PATHS`);
  - groups and new users (`GROUPS_CREATE`, `GROUP_ADD`, `NEW_USERS`);
  - Samba shares the README keeps open to guests, such as a public drop box (`SAMBA_GUEST_SHARES`). Every other
    share loses guest access;
  - anything the README says must keep working, such as SSH password login or a share. If the README needs root key
    logins, set `SSH_ROOT_LOGIN="prohibit-password"` (Debian/Mint). If it needs SSH left as is, set
    `SSH_HARDEN="no"` (FreeBSD). Keys the README names stay with `SSH_KEYS_KEEP`.
- **Prohibited items:** software, services and files the README or audit names as prohibited (`REMOVE_PACKAGES`,
  `DISABLE_SERVICES`, `REMOVE_FILES`). The toolkit's own lists (hacking tools, games, media) are applied anyway.
- **Everything else:** leave the defaults on. The fix options (`*_FIX`, `*_HARDEN`) default to "yes" because the
  scoring rewards them; turn one off only when the README protects what it would change.

### Answering the forensics questions

You are the player who reads the questions; the scripts are there to put the evidence in front of you.
- Read every question in `forensics-questions.txt`, then look for its evidence in `report.txt` (its last part is
  `forensics-answer.py`'s own try, with the candidates it was not sure of), `audit.txt` and `recon.txt`. Decode, count
  or compare as the question asks.
- Write the answers to `answers.json` in the round's folder: `{"1": "answer", "4": ["first", "second"]}`. The key is the
  question number; a list becomes one ANSWER line each. Follow the format of the question's EXAMPLE.
- Paste 2 runs `forensics-answer.py --apply` first, then types your answers in: they fill the blanks and replace the
  script's answer where you gave another one. Name only the questions you want to answer or correct.
- Answer only from what the scripts showed. A question whose evidence they did not show stays with the script; log it as
  "evidence not shown", because that is a gap to fix in the toolkit.
- The results row counts who answered (`answeredBy`: script, same, player, changed, blank). Rows without it are from
  before 2026-12-23, when only the script answered: do not compare their forensics points with later ones.
- `answers.json` stays in `rounds/`, which is never committed.

The toolkit holds destructive steps behind `forensics_gate` until the questions are answered.

---

## 6. The blind protocol

**Only blind scenarios are built and played** (Colby, 2026-12-22), on Windows and Linux: no public easy, medium or hard
ones. The build commands refuse any scenario whose yaml is in `scenarios/` of the checkout the scripts are loaded from,
before anything is uploaded or cloned, so load them from the public `main` checkout and point `$RepoDir` at the blind
tree. For an engine or build test only, add `-AllowPublic` (or `"allowPublicScenarios": true` in `pve.json`, and take it
out again afterwards).

Use it for scenarios written specifically to beat the toolkit.

- **Before a scenario's first pass is scored, do not open:**
  - its yaml;
  - the docs/testdata goldens for it;
  - its coach key;
  - the branch diff.
- Do not look around the VM by hand. The toolkit's own read-only paste-1 output is allowed.
- Write the config from the README, forensics report, audit and recon only. Run the scripts as pushed, with no hand
  fixes.
- Log the first pass: score, %, run time and every missed check title.
- After the first pass is scored you may:
  - read that scenario's yaml;
  - fix the toolkit (local commits);
  - rebuild if the harness or Bluefire changed;
  - replay with the **same config and seed**.
- Report the blind first pass and the replays separately. Never re-label a replay as a first pass.
- If you see something you should not have (even a count), say so in the log and the report. The first pass stands.
- If a check cannot pass even when every plant is undone (see F2), report it to the scenario author. Do not edit the
  scenario.

---

## 7. Logging results

After every round:
1. `results.ndjson` gets one line per run automatically: name, score/max/%, penalties, errors, runSec, timings,
   misses, `scriptsCommit`, note, the toolkit's hash, first pass / replay / held-out, misses per check type, whether the deep audit finished, and what it showed of the scored checks (RUNBOOK section 5).
2. In the round log (a private notes file, outside git), write:
   - scenario, OS and seed;
   - score and first-pass %;
   - run and round time;
   - each miss with its root cause, and the fix commit;
   - run errors and their causes.
3. Send a one-line score to the project owner, through whoever relays results (a coordinating agent, chat or an issue).
4. Remove the VM when the scenario is finished.

---

## 8. Failures already hit, and their fixes

Each entry: symptom, then cause, then fix. Check this list before debugging something that looks familiar.

**Pipeline and harness**

- **F1. Build fails validation right after a branch switch.** `dist/` was stale. Fix: `make build` after every
  checkout.
- **F2. A check can never pass (stock-line needle).** A `backdoor.line` check fails on any active line containing its
  needle. When the needle also matches a stock line, no player can pass it. Seen with `pam_permit.so` in FreeBSD's
  `/etc/pam.d/su` (stock `session required pam_permit.so`) and `env_keep` in FreeBSD's sudoers (stock
  `Defaults!/usr/local/sbin/visudo env_keep += ...`). Fix: in the scenario, by its author. Bluefire now has a test
  that fails when a line-backdoor check still fails after its plant is undone.
- **F3. History or journal forensics questions unanswerable.** run.sh / run-freebsd.sh deleted every shell history
  and vacuumed the journal *after* `bluefire build` had re-planted evidence. Fix: the guest scripts no longer touch
  histories, the journal or logs; Bluefire's own cleanup already handles them.
- **F4. A planted system-log message missing from `/var/log/messages` (FreeBSD) or `/var/log/syslog`.** The build
  cleanup emptied logs by writing a new file and renaming it over the old one. syslogd kept writing to the deleted
  inode, so the message went nowhere. Fix: logs are truncated in place (`truncate -s 0`).
- **F5. The build fails in a Debian scenario because a sysctl.d drop-in "doesn't apply".** systemd-sysctl applies
  `/etc/sysctl.d` and `/usr/lib/sysctl.d` files in name order, and `99-sysctl.conf` is not last: a file sorting after
  it wins. This is a scenario authoring point; the toolkit handles it too (F12).
- **F6. FreeBSD: `python3: not found` in paste 2.** The FreeBSD guest agent's PATH lacks `/usr/local/bin`. Fix: call
  `/usr/local/bin/python3` and `/usr/local/bin/bash` by full path. Also keep each guest-agent message under about
  1.2 KB of script: FreeBSD's qemu-ga hangs on messages of about 4 KB. `Write-PveLinuxGuestFile` sends files in
  chunks.
- **F7. The Proxmox API rejects a guest file write ("Wide character").** The text has non-ASCII characters. Fix: send
  it base64-encoded and decode in the guest.
- **F8. A round goes past the 75-minute wait (Mint).** The apt full-upgrade was slow (see section 5). Fix: collect
  with `Complete-PveLinuxRun` once `run-all.sh` has exited. When polling for that, do not use `pgrep -f run-all.sh`
  through the guest agent: the polling command line itself contains "run-all.sh", so it always matches. Use
  `pgrep -x run-all.sh`, or check for the process under `bash ./run-all.sh`.
- **F19. A config lists a package both to install and to remove.** The example config once shipped
  `INSTALL_PACKAGES=(x2goserver)`, and a README said to remove that same remote-desktop server. Now `--apply` stops
  before changing anything and names the package; fix `config.conf`. Start from the example and clear lists the
  README does not ask for.
- **F9. `Remove-PveVm 140` fails.** It takes the VM name, not the VMID.

**Toolkit (cp-linux-hardening), found by rounds**

- **F10. Every module exits at once and scores 0.** A planted umask of 000 made the saved `config.conf` mode 666, and
  the toolkit refused a world-writable config. Fix: a config owned by you or root is tightened (`chmod go-w`) with a
  warning. A config owned by someone else is still refused.
- **F11. FreeBSD pf never starts.**
  - `pfctl -nf` needs `/dev/pf`, so `pf.ko` must be loaded first.
  - Separately, pf rule checks failed on images with no `/etc/pf.conf` at all. Bluefire now starts one from a
    default-deny baseline.
  - Fix: the toolkit runs `kldload pf` before testing rules.
- **F12. Hardening "applied" but the check still fails.** Something layered over the edited file overrides it:
  - sysctl.d files sorting after `99-sysctl.conf`;
  - sshd drop-ins in `sshd_config.d` (the first value wins);
  - `/etc/rc.conf.d/<service>` on FreeBSD (read after `rc.conf`);
  - `loader.conf` tunables;
  - login.conf duplicate capabilities, where getcap uses the **first** occurrence.

  Fix: the toolkit reads and edits the effective layer.
- **F13. A pam.d edit is refused ("validation failed").** The sanity check required `pam_unix.so` in the file
  itself, but `/etc/pam.d/su` gets it through `@include common-auth`. Fix: an `@include common-*` is accepted.
- **F14. `Could not get lock /var/lib/dpkg/lock-frontend ... packagekitd`.** Fix: apt-get runs with
  `-o DPkg::Lock::Timeout=300`.
- **F15. Weak passwords "set" but the checks fail.** The config's passwords contained the user names. Fix: passwords
  are set by hash (`chpasswd -e`) with a warning.
- **F16. A file finder misses files.** `find -size -1M` matches only empty files (sizes round up to whole units).
  Use `-1024k`.
- **F17. A penalty for "a change before the forensics question that depended on it".** The intruder account was
  removed before its forensics answer was written. Fix: answer first (forensics-answer.py runs before the modules),
  and keep destructive steps behind `forensics_gate`.
- **F18. Forensics answers left blank.** Evidence sat in places a quick look misses:
  - extended attributes (Linux xattr, FreeBSD extattr);
  - rotated, compressed auth or web logs;
  - the journal or syslog under an application's tag;
  - another user's shell history;
  - a dropped certificate's subject;
  - the port a replaced `ss`/`sockstat` hides.

  `forensics-answer.py` has a solver for each. When one returns several candidates, it leaves the answer blank
  rather than guess (D-Bus names like `org.freedesktop.*` are filtered out of host answers).

**Planted-backdoor classes the toolkit now fixes**, in case a new one looks similar:
- programs from no package run by:
  - systemd generators;
  - udev `RUN` rules;
  - APT `Post-Invoke` hooks;
  - unit drop-ins;
  - anacron and cron.d;
  - mail aliases (`"|/path"`);
- `ld.so.conf.d` paths into data or temp directories;
- `LD_*` in login.conf or sudo `env_keep`;
- `auth sufficient pam_permit.so`;
- a console marked `secure` in `/etc/ttys`;
- trojaned base programs: Debian via dpkg md5sums and `apt-get install --reinstall`, FreeBSD pkgbase via
  `pkg check -s` and `pkg install -f`;
- Firefox autoconfig (`mozilla.cfg`) prefs that turn security off;
- `.git` folders in web roots;
- plaintext password lists.

---

## 9. Patch and merge flow

- Fix the toolkit, never the scenario. Scenario defects go to the scenario's author with the check ID, the stock line
  that matches, and a suggested needle.
- Commit on a local branch:
  - cp-linux-hardening: `feat/<topic>` on `main`;
  - bluefire: `fix/<topic>` on `main`.
  One cause per commit; the message says the symptom, the cause and the fix. No AI attribution trailers.
- Before committing, run:
  - `bash -n` on every changed script;
  - the FreeBSD test suites: `for t in freebsd/tests/*.sh; do bash "$t"; done` and
    `python3 -I -B freebsd/tests/test-forensics.py`;
  - in bluefire: `go vet ./internal/... && go test ./internal/...`.
- Run Python with `-B` (or delete `__pycache__`) so no compiled files appear, then check `git status --short`.
- **Hand-off as patch files.** The machine that pushes to IRIT-able is not this one:

  ```sh
  git format-patch --stdout <base>..<branch> | gzip -9 > <repo>-<topic>-on-<base>.patch.gz
  sha256sum *.patch.gz > SHA256SUMS
  ```

  - Send each file with its sha256, its base commit and its tip commit.
  - A series must apply on its stated base. Before sending, check it in a throwaway worktree:
    `git worktree add --detach /tmp/x <base> && cd /tmp/x && git am <patch>`.
  - A fix that depends on an unmerged branch is a separate patch based on that branch.
- Shared bluefire files: `pve.ps1`, `watch.ps1`, the check registry, the schema, `CHECKS.md` and `internal/engine` are
  also changed by the Windows host. Agree with it before editing them, and say which files and functions a patch
  touches so the patches can be applied in order.
- After a merge, point `pve.json` `cpBranch`/`cpBranchBsd` back at `main` (or clear them) and delete merged local
  branches.
