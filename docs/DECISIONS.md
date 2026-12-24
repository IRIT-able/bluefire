# Decisions

One entry per decision: the choice, what else was considered, and why.
Deviations from the original spec are marked **DEVIATION**.

## D1. Language: Go, two static binaries
- **Choice:** Go 1.27, `CGO_ENABLED=0`, cross-compiled for linux/amd64, windows/amd64 and freebsd/amd64 (`make build`).
- **Considered:** Rust (static too, slower to iterate, Windows service + cross-compile needs more setup); Python (needs an interpreter on every guest, hard to ship offline, source is readable so the answer key leaks); PowerShell + Bash pair (two codebases, the Dark-Blue problem).
- **Why:** one codebase, one file to copy into a guest, trivial cross-compilation, standard library covers HTTP, crypto, embedding.

## D2. Dependencies: only `gopkg.in/yaml.v3` and `golang.org/x/sys`, vendored
- **Considered:** a JSON-Schema library, a web framework, a JS framework for the UI.
- **Why:** offline builds. Fewer dependencies means a smaller vendor tree to audit. A schema library would also validate decoded data and lose YAML line numbers, which the spec requires.

## D3. Own JSON-Schema-subset validator over YAML nodes
- **Choice:** `internal/schema` implements the subset we publish (type, properties, required, additionalProperties, items, enum, const, pattern, min/max, minItems, uniqueItems, oneOf, `$ref` to `$defs`) directly on `yaml.Node`.
- **Why:** every error carries line and column; all errors are collected.

## D4. Schema is generated from the check registry
- **Choice:** each check type declares its parameters once in Go; `bluefire schema` emits the JSON Schema; a test fails if `schema/scenario.schema.json` is stale.
- **Why:** the validator, the published schema and the builder UI forms cannot drift apart.

## D5. Semantic host interface instead of shelling out from checks
- **Choice:** checks call `host.Host` (users, services, packages, files, policy stores, registry).
- **Considered:** checks run commands directly and tests mock an executor.
- **Why:** one check implementation can serve Linux, Windows and FreeBSD; the in-memory fake host lets every module's full lifecycle run in `go test` on any machine, including Windows modules on Linux.

## D6. Fixtures are mandatory
- **Choice:** a check type cannot register without at least one fixture providing `Fix` (and `Break` for penalty types).
- **Why:** makes "no check is done until all four functions pass the harness" mechanical.

## D7. Uniform Pass/Fail meaning
- **Choice:** `Pass` always means "good state"; penalty checks are ordinary checks with negative points that subtract while failing.
- **Considered:** separate penalty interface.
- **Why:** one state machine, one harness, and the scenario (not the code) decides whether a fact is scored or a penalty — required because the same software is required on one image and prohibited on another.

## D8. Safety interlock marker file
- **Choice:** `build --apply` and `selftest` need `/etc/bluefire-practice-vm` (`C:\bluefire-practice-vm` on Windows).
- **Why:** the tool deliberately weakens a machine; running it on a real workstation by mistake must be hard.

## D9. Tamper resistance is obfuscation plus authenticated state, and says so
- **Choice:** see DESIGN §5. Forensics answers are hash-only.
- **Considered:** fetching the key from a server (breaks "images score fully without the scoreboard"); TPM sealing (not available in most lab VMs).
- **Why:** matches "reasonable, not DRM".

## D10. **DEVIATION** — snapshot revert of a powered-off VM is not detectable without the scoreboard
- **Why:** after such a revert the disk is a self-consistent earlier state; there is no local witness. With the scoreboard the sequence regression is caught. Live reverts are caught locally as a time jump.

## D11. Password hashes computed in-process
- **Choice:** own sha512-crypt implementation with seeded salts; applied with `usermod -p`.
- **Why:** reproducible `/etc/shadow`; no dependency on `mkpasswd`/`openssl` in the guest.

## D12. Report is a static HTML file plus a loopback HTTP endpoint
- **Choice:** engine rewrites `ScoreReport.html` each tick (works from `file://`, the desktop shortcut opens it) and also serves `127.0.0.1:8640` for "score now" and team-ID entry.
- **Why:** the static file survives an engine crash and needs no port; the endpoint gives on-demand scoring.

## D13. Web builder talks to the local Go process for validation and YAML
- **Choice:** the SPA has no YAML parser; `/api/parse`, `/api/render`, `/api/validate`, `/api/readme` do the work.
- **Why:** one validator, zero JavaScript dependencies. Drafts autosave to `localStorage` and to a draft file on disk, so a reload (or a browser crash) loses nothing.

## D14. Scoreboard authentication: per-team HMAC keys derived from a round key
- **Choice:** update = JSON body + `HMAC-SHA256(HKDF(round_key, team_id), body)`, with a sequence number and timestamp.
- **Considered:** Ed25519 per image with enrollment (more ceremony for a coach setting up 6 VMs); TLS (certificate management in an air-gapped lab).
- **Why:** simple to set up; a leaked key only lets someone in the lab spoof scores, which the coach can cross-check against the image's own report.

## D15. Licence: MIT
- **Choice:** MIT. No Dark-Blue code (or any other project's code) was used, so GPL-3.0 is not required.
- **Considered:** GPL-3.0 (matches the reference project), Apache-2.0.
- **Why:** shortest licence a school can read; no obstacle to a coach adapting it.

## D16. Real-OS tests run in non-privileged systemd containers, plus a QEMU script
- **Choice:** `test/docker/` boots systemd with SYS_ADMIN/NET_ADMIN but not `--privileged`; `test/vm/qemu.sh` covers a real VM.
- **Considered:** privileged containers (would let a sysctl test change the test machine's kernel settings); VMs only (slow, large downloads).
- **Why:** safe on a developer's or CI machine, fast, and it still exercises real users, packages, services, PAM, UFW and MariaDB.

## D17. **DEVIATION** — Windows support is implemented but not run on real Windows (historical: superseded by D34, D35 and D40)
- **Why:** no Windows image, Vagrant or working VirtualBox was available where this was built. See docs/TESTING.md for exactly what was and was not exercised. The Vagrantfile and CI job exist so the first real run is one command.

## D18. Forensics answers come from scenario variables, not from probing the host
- **Choice:** a question's accepted answers are parameters (usually `${vars}` shared with the check that plants the evidence); `forensics.base64` and `forensics.sha256` plant their own evidence.
- **Considered:** deriving answers at build time by inspecting the machine.
- **Why:** the answer key can be produced on the author's machine without building, and is identical for the same seed. Answers are sealed as PBKDF2 hashes.

## D19. README difficulty rule
- **Choice:** `easy` lists services, software and tasks explicitly; `medium` lists services but moves required software into the story; `hard` has no lists at all (requirements and tasks are only in the prose). Individual checks add their own sentences (`prose` on the keep checks).
- **Why:** one predictable knob instead of per-item flags; teams learn to read.

## D20. What the planted "malware" really is
- Listeners: `nc -lk -s <bind_addr> -p <port>` on Linux (both Debian netcats read it; netcat-traditional takes a bare address and port as a random port on every address), `nc -lk <bind_addr> <port>` on FreeBSD (no `-e`, never outbound). SUID "shell": a copy of `/bin/true`. PAM hook: `pam_exec.so` running a script that is only `exit 0`, on an `optional` line. LD_PRELOAD: a shared object with no code (`internal/checks/assets/noop.c`). SSH key: 32 random bytes with no private key. Rogue APT source: a `.invalid` URL. Windows Run key / task / WMI consumer / startup file: `exit /b 0` scripts or `cmd /c exit 0`.
- **Considered:** real reverse shells bound to loopback (rejected: a practice image gets copied around; nothing on it should be dangerous if it escapes the lab).
- **`suid.unauthorized` is different:** it sets the SUID bit on a real program (for example `find`). That is a genuine local privilege escalation on the practice VM, as in real rounds; it is a permission misconfiguration, not a payload, and Revert clears it.

## D21. The engine's state file is encrypted, not just authenticated
- **Why:** found in testing: check ids and evidence in a readable state file gave answers away.

## D22. Coverage mode needs the debug passphrase
- **Why:** its report lists every check and how to fix it. Without a passphrase set at build time (`--debug-pass`) neither the debug view nor coverage is available on the image.

## D23. **DEVIATION** — "IIS FTP anonymous write" is scored on anonymous authentication being enabled
- **Why:** write permission in IIS FTP is an authorization rule per site and path; a reliable generic check would need the site layout. Disabling anonymous authentication is the fix teams actually apply. `win.registry` and `config.setting` cover site-specific cases.

## D24. Firewalls other than UFW are detected, not scored (except FreeBSD's pf)
- **Choice:** naming `nftables`, `firewalld` or `iptables` makes every UFW check a validation error and prints a warning that no firewall checks are available; the README states the named firewall.
- **Why:** the spec asks to detect and report; scoring three more firewall back ends was out of proportion.
- **Update (FreeBSD target, D41):** `firewall: pf` is scored with `bsd.pf_enabled`, `bsd.pf_required_rule` and `bsd.pf_extra_rule`. `ipfw` is accepted and named in the README but, like the Linux ones, has no checks. The UFW checks stay Linux-only.

## D25. `package.outdated` needs the old version to be installable
- **Why:** offline there is no archive of old versions; the author provides it through the deb cache. Inject fails with a clear message otherwise.

## D26. `browser.not_snap` plants nothing
- **Why:** a snap cannot be installed offline in a reproducible way. The check requires a base image that ships the snap (stock Ubuntu desktop) and refuses to build otherwise.

## D27. A (you) account that the build has to create gets a password
- **Choice:** `you.password` if given, else one generated from the seed and printed in the build log. An existing (you) account is never touched.
- **Why:** found in testing: a freshly created account is locked, which the (you) penalty check correctly reported.

## D28. Build cleanup truncates logs
- **Choice:** auth, apt, dpkg, syslog and the journal are emptied at the end of a build; shell histories are deleted.
- **Considered:** leaving logs for realism.
- **Why:** they list every planted package and account. Forensics evidence should be planted deliberately, not leaked by the build.

## D29. Config writes follow symlinks
- **Why:** found in testing: replacing `conf-enabled/security.conf` (a symlink) with a regular file broke a later Apache reinstall.

## D30. Scoring "on demand" goes through the running engine
- **Choice:** `bluefire-engine once` asks the service to score over loopback and only scores in-process if no service is running.
- **Why:** one writer for the state file.

## D31. Windows passwords and Revert
- **Choice:** on Windows an existing password cannot be read back, so reverting a weak-password check restores only accounts the check created.
- **Why:** there is no supported way to save and restore an NT hash.

## D32. Engine-stopped is engine-level, not a check module
- **Choice:** `engine.stop_penalty` fines each detected stop; the flag is always raised.
- **Why:** a stopped engine cannot run a check about itself; detection has to happen when it comes back.

## D33. Outcome of the independent review
An outside review of the finished code (28 findings) led to these changes:
- **One action, one payment:** a check can now carry several identities (`Desc.Also`). A service check also claims its package; `admin.unauthorized` also claims the account; every config-file check uses one canonical key (`conf:<file>:<section>:<key>`), so a dedicated check and a generic `config.setting` on the same line collide in validation. Penalties are deduplicated the same way.
- **`${var}` typing:** a variable becomes an integer only if it is a canonical integer; `0777` and `0123` stay text.
- **Deleted state file:** a small sealed anchor next to the engine records that the image has scored before and which instance it is; a missing or unreadable state file then raises `state-tamper`. Deleting both files is not detectable locally (the scoreboard still sees the pass counter go backwards).
- **Engine starts at the next boot, not during the build** (`--start` for testing), so a template left running does not consume round time or give every clone the same identity.
- **Debug passphrase off the command line** (`--debug-pass-file`, `$BLUEFIRE_DEBUG_PASS`), a lock-out on the debug page, and same-origin checks on the engine's local POST endpoints.
- **Suspend is not an engine stop:** running time excludes suspend (CLOCK_MONOTONIC / unbiased interrupt time).
- **Forensics:** only the last `ANSWER:` line below the ruler counts; the example block above it never does.
- **Host read errors give Unknown**, not Pass or Fail, for account checks and Windows program checks.
- **Windows:** lock-out no longer reads as "password matches"; program, feature, Defender and WMI queries are generic and filtered in-process so the PowerShell log does not name what is being looked for; IIS values are read with `appcmd /text:`; engine directories get an Administrators/SYSTEM-only ACL; files for an account without a profile go to the Public desktop; the default WMI filter name no longer collides with a built-in one.
- **Harness:** every fixture now also runs Inject → Revert with nothing in between and compares the machine, which caught one more revert bug (MySQL account).
- **Not changed, recorded as known limits** (see docs/TESTING.md): Windows boot identity under Fast Startup and after a clock step; `Set-MpPreference` behaviour with tamper protection; quoting of non-MSI uninstall strings; `apt purge` on revert leaves automatically installed dependencies; several checks accept only the most common form of a fix (for example `a2dismod autoindex` or a Group Policy setting is not recognised).

## D34. Update to D17: Windows check modules now run on real Windows
- After publishing, the CI `windows` job ran `bluefire selftest` on a real Windows Server 2022 machine. 43 of 45 lifecycles passed on the first run; three defects were fixed and all 45 pass.
- Still not run on real Windows (at that date): a full image build, the engine as a service, and Windows 10/11. D35 and D40 update this.

## D35. Full Windows image build verified on Windows Server 2022
- CI now builds `windows11-easy` end to end on a real Windows Server 2022 machine (see docs/TESTING.md). Two more defects were found and fixed: the engine folder's permissions were being reset file by file, which left the service unable to start, and the service's registered command line carried stray quotes.
- Windows 10/11 and Server 2019 remained unverified on real machines at that date; see D40 for Windows 11.

## D36. Long Windows scoring passes; start gate
- **Last report without the lock:** the control page and `/api/report` read the last report through an atomic pointer. A pass holds the engine lock for its whole run, which on Windows 11 took about the whole interval, so the page never answered.
- **A slow pass is not a stopped engine:** the clock bookkeeping also runs at the end of a pass, so stop detection measures only the gap between passes. Before this, a 58-check Windows 11 pass (3m45s) was fined as a stopped engine on every tick.
- **`engine.start_button`:** the round clock (`Elapsed`) stands still until the competitor presses Start round on `/start`; time counts from the press, not from the next pass. Pressing returns at once (an atomic, not the lock). On Windows a Run-key launcher opens `/start` in Edge kiosk mode at each logon until the round runs. It is a soft gate: Alt+F4 or Ctrl+Alt+Del get past it, which is acceptable for practice.

## D37. Round mechanics: time limit and team ID modes
- **`engine.time_limit` freezes the score.** The first pass that finds `Elapsed >= limit` records `State.TimeUp`, `TimeUpAt` and `FrozenFines` (how many fines existed), and from then on does not run the checks: it re-scores from each check's stored last state, writes no events, fines or history points, and sends no gain/loss notifications. Later fines (for example a stopped engine) are cut off by `FrozenFines`. All of it is in the sealed state, so it survives a restart. `Elapsed` is round time, so with `start_button` the limit counts from Start round. The pass that notices the limit is not scored, so the final score can be up to one interval earlier than the exact limit; a hard cut at the limit would need the engine to run a pass at that moment.
- **Warnings:** 30 minutes left, 5 minutes left, time up; each once, remembered in `State.Warned`. A limit of 30 minutes or less has no 30-minute warning (and likewise 5). If a restart finds several crossed, only the most urgent is announced.
- **`engine.team_id`: `off` (default) | `optional` | `required`.** Solo practice is never blocked or nagged, so no setting means no team box. A configured `scoreboard` with no `team_id` means `optional`: the scoreboard cannot report without a team, and the control page box was already how teams entered one. `required` shows a Team ID field on the Start page and refuses Start round (HTTP 400) until the ID matches `engine.team_format` (default `^[0-9]{2}-[0-9]{4}$`; the regex is validated when the scenario loads). It needs `start_button: true`, because that page is where the ID is asked; the scenario validator rejects it otherwise. The team is applied by the next pass (the handler cannot wait for the engine lock) and saved with the state.
- **Report:** "x out of y scored vulnerabilities found", round time, time remaining, last update time, and the scoreboard status line only when a scoreboard is configured. No competition branding.

## D38. Tamper flags that fire on legitimate use
Teams copy the same image to their own machines, so hardware, MAC, time zone and clock differences must not look like tampering. Flags stay informational (only the stop penalty changes the score).

| Situation | Flags before | Now |
|---|---|---|
| Built image first booted on another machine, clock hours or days off | none (first pass compares nothing); but a Windows boot id that moved with the clock counted the whole uptime again | none |
| Wrong host clock at boot, time sync steps it back or forward a minute later | `clock-rollback` / `time-jump`; on Windows also a phantom reboot (boot time moves with the clock) that double-counted uptime | none: steps in the first 10 minutes of uptime are ignored |
| VM paused or resumed, wall clock catches up | `time-jump` above 2 minutes | none up to 5 minutes; longer looks like a snapshot revert and is flagged |
| Reboot mid-round, RTC behind the last pass | `clock-rollback` at once | judged again after the first 10 minutes: only a clock that stays behind is flagged |
| Windows Fast Startup (boot id and counters unreliable, engine restarted) | possible `engine-stopped`/`time-jump`, whole uptime added to round time | counters going backwards mean a new boot; a restarted engine does not flag forward wall drift; elapsed uses suspend-free time |
| Disk copied to another host between boots | `clock-rollback` if the new host's clock is behind | as the reboot row |
| Engine binary briefly locked by a scanner | `integrity` at once | needs 3 failed passes in a row (a missing or changed file is still immediate) |
| Power loss right after the first pass | anchor existed without state: false `state-tamper` | anchor is written after the state file; state read retries on a locked file |
| Engine stopped, running clock set back, live snapshot revert, state deleted or edited, binary replaced | flagged | still flagged (tests in `engine_tamper_test.go`) |

- **Windows boot id is constant** (`"win"`): the kernel boot time moves when the clock is stepped and Fast Startup keeps it, so a reboot is recognised only by the uptime counters going backwards. A reboot is missed only if the new boot already ran longer than the last pass saw, which the engine's start at boot rules out.
- **Accepted gaps:** setting the clock back within 10 minutes of boot, and a snapshot revert shorter than 5 minutes, go unflagged. Neither gains more than those minutes, because round time comes from monotonic counters only.
- **Unverified on real VMs:** that the unbiased interrupt time excludes the Fast Startup shutdown, and the size of the VMware Tools / w32time step.

## D39. A failed policy read is Unknown, not not-fixed
- A policy read (Defender preference, appcmd, secedit) that fails with anything other than `host.ErrNotExist` makes the check Unknown, which keeps the last known state. Only `ErrNotExist` means "not set" and scores as not fixed.
- Reason: on a real practice round a busy Defender (0x800106ba) right after hardening made the read fail, the check scored Fail, and a fixed item dropped for a pass. A failing appcmd or secedit did the same.

## D40. Update to D17, D34 and D35: Windows 11 and Server 2022 run in practice rounds
- Since 2026-12-10 Windows 11 and Windows Server 2022 images (including the domain controller scenarios) are built and played as practice rounds on a Proxmox cluster (`lab/proxmox/`): a tools CD and a scenario CD build the image, it is shut down and snapshotted, and each round reverts, boots, presses Start round, and runs a hardening script as a student. That exercises booting a built image (the engine starting by itself) and the start gate.
- Long builds on these images found fixes recorded in git: Windows Update is paused only while a build runs, a feature enable falls back to `dism.exe`, BITS jobs are created as SYSTEM through a one-shot task, and the Nmap installer was replaced by a portable archive because Npcap's installer cannot run silently.
- Still not run on real machines: Windows 10, Server 2019. Desktop toasts and sounds are not recorded as seen on a real desktop.

## D41. FreeBSD 15 is a third target
- **Choice:** `target.os: freebsd` with its own host implementation (`pw`, `sysrc`/`service`, `pkg`, `sysctl`, `kldstat`, `chflags`), an rc.d script for the engine (`bluefire_engine`, run under `daemon(8)` so it restarts), `pkg_cache` for offline installs, `pf`/`ipfw`/`none` for `firewall`, and BSD-specific check types (`bsd.*`: rc.conf, loader.conf, periodic, pf, doas, kld modules, chflags). Many Linux check types also run on FreeBSD (the catalog marks each type's OS list). `make freebsd` builds `dist/freebsd/`. The scenario `freebsd15-easy` ships with it.
- **Considered:** treating FreeBSD as "Linux with different paths". Rejected: users, services, packages and the boot id all differ (FreeBSD has no kernel boot id, so the engine writes a random one under `/var/run` each boot).
- **Status:** tested on the in-memory FreeBSD fake and cross-compiled and vetted with `GOOS=freebsd`. No `selftest` or end-to-end run on a real FreeBSD machine is recorded in this repo (see docs/TESTING.md). Desktop notifications are not implemented on FreeBSD.

## D42. `check.AfterCleanup` and read order
- **Choice:** a module can implement `check.AfterCleanup` to plant its evidence again after the build's final cleanup (which clears the event logs). `forensics.eventlog` uses it. Separately, the engine reads every check that another check's `after` names (the forensics questions) last in each pass.
- **Why:** the cleanup took the planted Application-log event with it; and on a slow pass (over a minute on a domain controller) a question answered just before a fix was seen as answered after it and fined.

## D43. Answers only after the round ends: the review page
- **Choice:** the build seals the answer key into the bundle a second time, under its own key (`seal.ReviewKey`). The engine's loopback page `/review` first asks the competitor to confirm, then scores once more and ends the round for good: the score freezes as it does when time runs out, the report and scoreboard show an `answers-revealed` notice, and the end is written to both the state file and the anchor, so a restart or a deleted state file cannot reopen scoring. Only then does `/review` show every check with its result and fix (the coach debug view, without a passphrase), and `/review/key` the full answer key, forensics answers included. Every README says where the page is and that opening it is final. `bluefire build --no-review` leaves the key off the image.
- **Also:** the answer-key goldens in `internal/docs/testdata` are now hashes (`<id>.key.sha256`), because the repo is public and the plaintext keys gave every scenario's answers away. `TestNoAnswerKeysInRepo` keeps plaintext keys out.
- **Considered:** keeping the key off the image and releasing it from the coach's machine or the scoreboard once the image reports an ended round. That is stronger, but needs a second machine in the loop and does not work offline on a single image. It could be added later on top of the same "ended" state.
- **Cost:** forensics answers were previously only ever hashes on the image (§5). They are now also inside the sealed bundle, so someone who disassembles the engine to recover the image secret can read them without ending the round. That is the same level of protection every check definition already has; ending the round normally leaves a visible notice.
- **Not covered:** the scenario yaml is still public. A player who reads `scenarios/<id>.yaml` sees the answers without ending anything; blind scenarios need to be kept out of the public repo for the review page to be the only way in.
- **Pipeline:** `pve.ps1` and `pvel.ps1` no longer run `bluefire key` while building a practice VM. After the score is written they POST `confirm=end` to the image's `/review`, which freezes the score, and save `/review/key` under `coach-keys/`.

## D44. Lab status through a file, not guest exec
- **Choice:** the build and the engine write `status.json` (stage, counts, score totals) in the engine data directory, and the round loop writes `bf-loop/step`. A read-only monitor reads those two files with the Proxmox guest agent's `file-read` (`VM.GuestAgent.FileRead`) instead of running a script in the guest (`VM.GuestAgent.Unrestricted`).
- **Why:** this is the least privilege that works on PVE 9. FileRead cannot run or write anything, but it can read any file in the guest, the sealed answer material included. `lab/proxmox/STATUS.md` states that cost and lists the options turned down: the guest pushing its own status (a credential in every image, and outbound network), Audit-only agent calls, and a LAN endpoint on the engine.

## D45. A prohibited Windows program with no installer is an Add/Remove stand-in
- **Choice:** `program.prohibited` whose installer is not in `msi_cache` writes an Uninstall key named `bf-stub-…` with that display name and no uninstall command. Removing the key is the fix. A real `msiexec` failure still fails the build.
- **Considered:** requiring every scenario to ship the MSI (builds then depend on installers we may not have), and skipping the check (the image would not score it).
- **Why:** planted programs are inert stand-ins. The check only looks at the display name. A required program still needs a real installer.

## D46. A round ends before its misses are read, and settling forces scoring passes
- **Choice:** after the run, the pipeline presses the engine's own "Score now" (`POST /score`) between reads and calls the score settled after two more unchanged passes and a short quiet time (Windows 3 min, Linux 2 min). It then ends the round (`POST /review`), records that final report, and only then opens the coach debug view and the answer key.
- **Considered:** the old wall-clock wait (6 or 4 idle minutes, during which the engine might score only once or twice on a domain controller), and reading `/debug` before ending the round.
- **Why:** passes are what change a score, not minutes, so counting forced passes is both faster and surer. Reading the misses while the round could still score broke the blind rule for the pipeline's own player, and the frozen score after `/review` could differ from the one logged. After the end every pass is frozen and instant, so `/debug` no longer costs a full pass. A fix that only takes effect minutes after the run needs a longer `-SettleMinutes`.

## D47. A Windows build runs its PowerShell in one long-lived process
- **Choice:** during `bluefire build --apply` and `bluefire selftest`, the Windows host sends each PowerShell script over stdin to one powershell.exe, which runs it in a child scope with the old preferences set globally for its duration (`$ErrorActionPreference='Stop'`, no progress; CDXML cmdlets such as ScheduledTasks and Defender read the global one) and returns its output and `-Command`'s success rule (the last statement's `$?`). Requests come on their own inherited pipe, so stdin stays NUL and a native command that prompts reads EOF as before. The worker ends before cleanup clears the event logs (it logs its own exit there). Scripts that name `exit`, `SetShouldExit` or `Stop-Process`, and those that change Defender's settings, still start their own process (Defender judges a long-lived process by all it has run, and blocked the second Defender change of a domain controller build). A script that outlives the command timeout kills the worker and its children; the next script starts a new one, and a worker is replaced after 250 scripts. `BF_PS_WORKER=0` turns it off.
- **Considered:** caching reads during injection (wrong: each injection changes what the next read must see), running checks in parallel (the build must stay ordered for its undo journal), and a worker in the scoring engine too.
- **Why:** a powershell.exe start costs 1 to 5 s on a practice VM and a build runs a few hundred scripts, most of a Windows build's time. On a fast PC, 15 trivial scripts took 3.1 s in their own processes and 41 ms in the worker. The engine keeps one process per query: a powershell.exe that never exits beside the competitor's session would look like something a hardening script should hunt down, and its scoring passes already run each query once (`BeginPass`). Tests compare the worker with its own process on output, errors, exit codes, isolation between scripts and timeouts.

## D48. The Windows binaries keep their symbols
- **Choice:** the Windows build no longer passes `-ldflags "-s -w"`. Linux and FreeBSD builds are still stripped.
- **Considered:** a Defender exclusion for the engine's folder (the image would ship with a weakened Defender, which the scenarios themselves score), and restoring the file from quarantine after the fact (the round is already lost).
- **Why:** Microsoft Defender removed the stripped engine from three practice VMs on 2026-12-23 as `Trojan:Win32/Bearfoos.A!ml`, a machine-learning false alarm, once it ran as a service; those rounds had no score. The same source built with its symbols ran a whole round, the toolkit's own Defender scan included, with no detection. The file is larger, which does not matter on a VM.
- **Update, same day:** not enough by itself. The build with symbols also played later rounds without a detection, but on a Windows 11 VM that had been restarted after the round Defender removed it too, under the same name. So: no restart of a Windows guest between paste 1 and the recorded score. What would settle it is a signed engine, or Microsoft clearing the false alarm; neither is done.
- **Decided 2026-12-24 by the owner of the practice VMs:** one Defender exclusion, for the file `C:\Bluefire\bluefire-engine.exe` only, set by the pipeline at the end of a build and right after a round's revert. Defender had removed the engine in about one Windows round in ten, once three minutes after the boot and before any toolkit run. No folder, process or extension exclusion; real-time protection stays on, and what the scenarios score about Defender does not change (their planted exclusion is all of `C:\`). It is for practice VMs only.
