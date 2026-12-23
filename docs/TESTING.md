# Testing

Everything at once, without GitHub:

```bash
bash tests/run-tests.sh                        # on a Linux host with go, pwsh, python3, shellcheck and podman or docker
bash tests/run-tests.sh --linux USER@HOST      # from anywhere with an ssh key; copies the working tree there and cleans up
bash tests/run-tests.sh --only go-test,fuzz    # some parts; --list names them, --logs DIR keeps the output
```

It prints one table of passed, failed and skipped parts with the reason for every skip, and exits 1 when something failed.
`tests/local.conf` (git-ignored, see `tests/local.conf.example`) can hold the host.

## Layers

| Layer | Command | What it proves |
|---|---|---|
| Unit, golden, end-to-end on the in-memory hosts | `make test` (runs `go vet` for Linux, Windows and FreeBSD first) | validator and line numbers, scoring rules (requires, groups, dedupe, ordering fines, Unknown), tamper detection, sealing, README/answer-key output, every check module's full lifecycle on the Linux, Windows and FreeBSD fakes, all 29 shipped scenarios build to exactly 0 points on several seeds (and their README and answer key match the goldens), reproducible builds, builder round trip, scoreboard, coverage |
| Fuzzing | `make fuzz` | no input can crash the scenario loader; every rejection carries a positioned diagnostic |
| Real Linux, containers | `test/docker/run.sh <base> [scenario fix-script]`, `test/docker/all.sh` (the six bases CI also runs) | every Linux check module against the real OS (`bluefire selftest`), then build → 0 points → reference fix script → full marks → stop a critical service → penalty |
| Real Linux, scoreboard and coverage | `test/docker/m5.sh` | an image reports to the scoreboard, coverage mode reports a fix script as 100 %, scoring continues with the scoreboard gone |
| Real Linux, virtual machine | `test/vm/qemu.sh <cloud-image> <scenario> <fix-script>` | the same in a real VM, plus a reboot: the engine restarts by itself and keeps its score |
| Windows registry API | Wine, `bluefire.exe selftest --no-accounts --only win.…` | the registry-backed Windows checks against a real Win32 registry implementation |
| Practice pipeline | `pwsh -File lab/proxmox/tests/round-records.ps1`, `python3 lab/proxmox/tests/audit-tool.py`, `bash lab/proxmox/tests/backup-collect.sh` | made-up Windows, Linux and FreeBSD rounds through the real round functions with a fake guest: what a row records, retries of the deep audit, held-out rounds; the audit matcher; what a backup copies and leaves out |
| Real Windows | CI job `windows` (Server 2022): `bluefire selftest` and `test/windows/e2e.ps1`; `test/vm/windows/Vagrantfile` | every Windows check module's lifecycle and a full image build end to end |
| Real Windows 11 / Server 2022, practice rounds | `lab/proxmox/` scripts (Proxmox cluster; run by hand, not in CI) | images built from tools and scenario CDs, booted from the snapshot, Start round pressed, a hardening script played, the score and the coach debug view collected. Evidence is the lab scripts and git history; the per-round results files are not in git |
| Real FreeBSD | none recorded | `bluefire selftest` exists for FreeBSD but no run on a real FreeBSD machine is recorded here |

CI (`.github/workflows/ci.yml`) runs the unit layer (`make test`), the fuzzer, the Linux container harness for six bases and the real-Windows job on every push and pull request (jobs `test`, `linux-targets`, `windows`). The `test` job also checks that `schema/scenario.schema.json` and `docs/CHECKS.md` are current (`make docs` then `git diff --exit-code`), that `gofmt` is clean, that the vendored modules build offline, and cross-compiles for Linux, Windows and FreeBSD.

The doc goldens in `internal/docs/testdata` are pinned to LF by `.gitattributes`, so `internal/docs` passes on Windows checkouts with `core.autocrlf=true`.

The lifecycle harness (`internal/check/harness.go`) runs, for every fixture of
every type:

```
scored:   Inject → Check=Fail → Fix   → Check=Pass → Revert → Revert → machine identical to before
penalty:  Inject → Check=Pass → Break → Check=Fail → Restore → Check=Pass → Revert → Revert → identical
```

It rebuilds the module from sealed parameters between Inject and Check, exactly
as the engine does, so a module that hides state in struct fields fails.

## The independent suite (`tests/`)

The tests above were written by the author of the code and prove what the author meant. `tests/` is written from the
other side: from what a competitor, CyberPatriot and the CIS benchmarks need. The requirements and the gap against the
older tests are in [`tests/TEST-PLAN.md`](../tests/TEST-PLAN.md); the bugs it found are in
[`tests/FINDINGS.md`](../tests/FINDINGS.md); how strong the tests are (mutation scores) is in
[`tests/MUTATION.md`](../tests/MUTATION.md).

| File (`tests/invariants/`) | What it checks | Requirement |
|---|---|---|
| `oracle_test.go` | every shipped scenario, two seeds: fresh build scores 0; every scored check that has an **independent fixer** (`fixers_test.go`) passes when fixed the way a competitor would, and no fix ever fines the player; for the rest, the engine reaches the maximum after the check's own Revert (reported, and a failure under `BF_STRICT=1`) | BF-S1..S4, BF-C4, BF-C6 |
| `fixers_test.go` | the fixers: set a password, write a config line, set a registry value, answer a forensics file. They use host primitives only and the CIS boundary value (`>=14` means 14 counts) | BF-C4 |
| `alternates_test.go` | other spellings of a fix are accepted: sshd keyword case, `=` separator, quotes, CRLF, extra blanks; sysctl file+live and drop-in; boundary values of Windows policies; account removal both ways | BF-C4 |
| `engine_properties_test.go` | the scoring rules against a reference model written from the rules, 3000 random scenarios; unknown never moves points; fixing never lowers the score; the advertised maximum is reachable in every shipped scenario | BF-E1..E3, BF-S3 |
| `forensics_files_test.go` | the answer file edited the way people edit it: placeholder replaced, no space, lower-case label, trailing period, CRLF/LF, BOM, example block deleted; wrong, blank, example-only, sentence and candidate-list answers rejected | BF-P4 |
| `revert_test.go` | build then revert returns the stock machine; a second revert changes nothing | BF-C3 |
| `parsers_test.go` | answer normalisation, `secedit` and `auditpol` parsers: properties and a fuzz target (`FuzzParsers`) | BF-P1, BF-P4 |

Run: `go test ./tests/...` (about 70 s). `BF_STRICT=1` turns the known bugs from skips into failures. Fakes only: nothing in
`tests/` touches the machine it runs on.

### Known bugs

A test that fails because the code is wrong is not changed to pass. It is skipped with a finding id (`KNOWN F-...`), and
when the code is fixed the test fails with "no longer reproduces" so the mark gets removed.

### Mutation testing

`go run ./tests/mutation/gomutate -pkg internal/engine -tests ./internal/engine -n 250 -seed 1` plants one defect at a
time (negate an `if`, flip an operator, `&&`/`||`, `return true/false`, delete a call) in a **copy** of the repository,
runs the tests, and counts defects the tests did not notice. Compile errors are not counted. The same seed gives the same
sample, so "before" (the package's own tests) and "after" (plus `./tests/invariants`) are comparable. CI runs it weekly
(`.github/workflows/mutation.yml`); it never gates a pull request.

## Why the containers are not privileged

The test containers boot systemd with `--cap-add SYS_ADMIN --cap-add NET_ADMIN`
but without `--privileged`. `/proc/sys` therefore stays read-only: a test can
never change kernel settings on the machine running the tests. The cost is
that `sysctl.setting` is verified in containers through the configuration
files only; the running-kernel half is exercised in the QEMU run.

The containers have no desktop. The Dockerfile creates empty LightDM/X11
config files and installs `dconf-cli`, so display-manager and dconf checks run
against real tools but not against a real desktop session.

## Results recorded for this release

The Linux, Wine and Windows Server 2022 rows are from the last full run (2026-11-28, 89 check types then; the catalog now has 121, so selftest runs more fixtures on a fresh run). The raw logs were in `test/out/final/*.log`, which is not committed (`/test/out/` is in `.gitignore`).

| Target | Where | Module lifecycle (`selftest`) | End-to-end scenario |
|---|---|---|---|
| Ubuntu 22.04 | container | 81 passed, 0 failed, 2 skipped | `ubuntu2204-easy`: 0 → 66/66 → 61 after stopping ssh |
| Ubuntu 24.04 | container | 81 / 0 / 2 | `ubuntu2404-medium`: 0 → 126/126 → 122 after stopping apache2 |
| Debian 12 | container | 81 / 0 / 2 | `debian12-hard`: 0 → 144/144 → 138 after stopping smbd |
| Debian 12 | **QEMU/KVM virtual machine** | 81 / 0 / 2 (live kernel settings writable) | `debian12-hard`: 0 → 144/144; after a reboot the engine restarted by itself, still 144, no tamper notices; 138 after stopping smbd |
| Debian 13 | container | 81 / 0 / 2 | `debian12-hard`: 0 → 144/144 → 138 |
| Linux Mint 21.3 | container | 81 / 0 / 2 | `mint21-ssh-medium`: 0 → 114/114 → 109 after stopping ssh |
| Linux Mint 22 | container (see note) | 81 / 0 / 2 | `mint22-ftp-hard`: 0 → 161/161 → 155 after stopping vsftpd |
| Windows registry checks | Wine | 11 passed, 0 failed | not applicable |
| Windows Server 2022 | GitHub Actions runner (real Windows) | 45 passed, 0 failed, 2 skipped | `windows11-easy`: service running, 0 → 75/75 → 70 after demoting an administrator; 70 after a service restart |
| Windows 11, Server 2022 (incl. domain controllers) | Proxmox VMs, practice rounds | no selftest log recorded | built and played from 2026-12-10 on; per-round scores are kept by the lab scripts (not in git), so no score is recorded here and not every scenario is known to have reached full marks |
| Windows 10, Server 2019 | not run | not run | not run (fake-host tests only) |
| FreeBSD 15 | not run | not run | not run: fake-host lifecycle of every FreeBSD fixture and `freebsd15-easy` end to end on the fake (0 → full marks → penalty) only |

The two skipped fixtures are `package.outdated` and `browser.not_snap`.
Scoreboard and coverage (`test/docker/m5.sh`, Ubuntu 22.04): image reports as
its team, coverage of the reference script is 14 of 14, the board follows the
score, and the image keeps scoring with the scoreboard stopped.

Notes:

* The community container image used for Mint 22 (`linuxmintd/mint22-amd64`)
  identifies itself as Ubuntu 24.04 in `/etc/os-release`. Treat Mint 22 as
  verified only as far as that image is Mint; Mint 21.3 identifies correctly.
* The last code change (clearing systemd's start-rate counter before a service
  restart) was made after the other targets' final run and was re-run on
  Mint 22, the target that exposed it, plus the unit tests.
* Bugs these real-system runs found and that are now fixed: a readable state
  file, a symlinked config file being replaced by a regular file, a locked
  (you) account when the build creates it, the dconf helper inheriting root's
  session, a firewall revert that left the live firewall on, and systemd's
  start-rate limit failing a build with several vsftpd settings.

## What has not been verified, and why

* **Windows beyond Windows 11 and Server 2022.** The CI `windows` job runs on a real Windows
  Server 2022 machine: `bluefire selftest` (all 45 Windows module lifecycles)
  and `test/windows/e2e.ps1` (a full build of `windows11-easy`, the engine as
  a Windows service, clean score, fix script, penalty, service restart).
  Those first real runs found five defects, now fixed: uninstall-command
  quoting, starting a service that is already running, stopping one that is
  still starting, a folder permission change that stopped the engine service
  from starting, and service registration quoting. Windows 11
  and Server 2022 images (many scenarios, including domain controllers) have since
  been built and played in practice rounds on Proxmox VMs, which exercises
  booting a built image and the start gate (see the results table).
  **Not** run on real machines, as far as this repo records: Windows 10, Server
  2019, the `winserver2022-medium` scenario (needs IIS and FTP
  installed), and desktop notifications (toast, sound). Also unverified: where Windows puts the profile of
  an account that Bluefire created and gave files to before its first logon.
* **Desktop sessions.** Notifications (`notify-send`), sounds and the desktop
  shortcut were not seen on a real desktop. dconf checks were verified with
  the real `dconf` tool in a container, not in a logged-in GNOME/Cinnamon session.
* **`package.outdated` and `browser.not_snap`** run only on the fake host: the
  first needs an old package version in a local cache, the second a base image
  that ships the Firefox snap.
* **ARM.** x86-64 only (the inert preload library is an x86-64 object).

* **FreeBSD.** `host.FreeBSD` (pw, sysrc/service, pkg, sysctl, kldstat, chflags), the
  engine's rc.d script, its clock and `lab/proxmox/freebsd/run-freebsd.sh` have only been
  compiled and vetted (`GOOS=freebsd`) and tested on the in-memory FreeBSD fake; this repo records no run on a real FreeBSD machine (the Proxmox lab has a FreeBSD template and build script, but no result is recorded).
  Run `bluefire selftest` in a FreeBSD 15 VM before trusting a FreeBSD image. Desktop
  notifications are not implemented on FreeBSD (the engine stays silent).

## Known limits found in review (not fixed)

* Windows boot identity (`BootTime`) may be wrong under Fast Startup or after a
  clock step, which would mis-count running time or raise a false notice.
* `win.defender realtime` depends on tamper protection being off in the base
  image, and Windows may turn real-time protection back on by itself.
* Uninstalling a non-MSI Windows program through its `UninstallString` may fail
  on quoting; MSI products and Windows features are handled.
* On Windows, password checks test a logon. With a lockout threshold set, the
  engine's own probes can lock a still-weak account; the check then reports
  Unknown (no points move) until the lockout expires.
* `revert` purges packages a check installed but not the dependencies apt
  pulled in with them. Reverting a snapshot is the reliable way back.
* Some checks accept only the usual form of a fix: `apache.directory_listing`
  does not recognise `a2dismod autoindex`; the Windows registry presets do not
  see a setting applied only through Group Policy; `firewall.ufw_required_rule`
  wants an allow or limit rule naming the port itself.
* A competitor with root who deletes both the engine's state file and its
  anchor resets fines and notices without a local trace.

### Rerunning mutation testing and reading the score

`go build -o gomutate ./tests/mutation/gomutate`, then per area (same seed and `-n` for before and after):

```
./gomutate -pkg internal/engine -tests ./internal/engine -n 250 -seed 1                         # before: the package's own tests
./gomutate -pkg internal/engine -tests "./internal/engine ./tests/invariants" -flags -short -n 250 -seed 1   # after
```
Areas: `internal/checks` (n=250), `internal/engine` (n=250), `internal/build` (n=120). `-out file.json` keeps every mutant with its result;
`-list` only counts. About 20-40 minutes per area on 7 workers. Or run the `mutation` workflow (Actions > mutation > Run workflow).

## How to read a mutation score

A "mutant" is the code with one small deliberate defect (an `if` negated, `==` turned into `!=`, a removal call deleted, a pattern emptied).
The tests are run against it. **Killed** = a test failed (good: the tests noticed). **Survived** = every test still passed, so the tests would not
notice that bug. **Invalid/compile error** = the mutant did not build or parse; it is not counted.
`score = killed / (killed + survived)`. A low score means the tests mostly check that code runs, not that it is right. Scores are comparable only
with the same seed and sample size (the same mutants are drawn). The tester first runs a **control** (unmutated code must pass) and aborts if it
does not, so a broken environment cannot pass for a good score. Survivors are listed in the JSON output (`result` = `survived`, with file, line and
the change): each is either a missing test (add one, rerun with the same seed) or an equivalent change that cannot matter.
