# Every action of the practice pipeline, and how to run it

What can be done on the cluster for this project, how it was done before `bf`, what was missing, and the `bf` command now.
The old way still works in every case: `bf` calls the same functions and writes the same files.
How to use it: [BF-QUICKSTART.md](BF-QUICKSTART.md) (a person), [BF-AGENTS.md](BF-AGENTS.md) (an AI tool or a script).

"pve.ps1 / pvel.ps1" are the Windows and the Linux/FreeBSD side in `lab/proxmox`. "Dot-source" means: open pwsh in the checkout,
load the file, set `$RepoDir` and `$BfExe`, call the function.

## Playing a round

| Action | Before | What was missing | Now |
|---|---|---|---|
| List scenarios | `ls` in the blind tree, compare with `results.ndjson` by hand | no view of played and unplayed; easy to open a file and lose the blind play | `bf scenarios [--unplayed]` |
| Validate a scenario | `bluefire validate`, `bluefire plan` | their messages name what is planted | `bf scenarios validate NAME` (yes or no; `--save` for the author) |
| Add a scenario | copy a file into the blind tree | nothing checked it, or that it is not public | `bf scenarios add --file F` |
| Mark held-out | dot-source, `Set-PveHeldOut` | only from pwsh | `bf scenarios hold-out NAME` |
| Build | dot-source, `New-PvePracticeVm` / `New-PveLinuxPracticeVm` | tied to the shell that started it; the output names plants when it fails; the disk split between the sides was only in the brief | `bf build SCENARIO` |
| Pick up a lost build | dot-source, `Resume-PvePracticeVms` / `Resume-PveLinuxPracticeVms` | only from pwsh | `bf resume VM` |
| How far a build is | `Watch-PveBuild`, `tools/buildwatch.sh` | shows the log | `bf build-log VM`, `bf status` |
| Start a round | dot-source, `Start-PveRound` / `Start-PveLinuxRound` | the toolkit branch was an environment variable to remember twice | `bf start VM [--toolkit BRANCH]` |
| Audit and report | files in `rounds/<vm>-<time>/` | one had to know which files hold answers | `bf report VM [WORD]` |
| Run the audit again | the agents' own scripts in `~/logs` | not in the repository | `bf reaudit VM` |
| Write the config | an agent, from the README and the reports | no help or check outside an agent | `bf config VM --example`, `--guide`, `--check FILE` |
| Try an unpublished fix | `tools/overlay.ps1` (Windows); a local branch in `BFL_CPBRANCH` (Linux) | two ways | `bf overlay VM FILES`; `bf start VM --toolkit BRANCH` |
| Run the fixes, settle, score | dot-source, `Invoke-PveRun` / `Invoke-PveLinuxRun` | died with the ssh session | `bf run VM CONFIG` |
| Score again after an interruption | dot-source, `Complete-PveRun` / `Complete-PveLinuxRun` | could write a second row, or score a void round | `bf score VM` (one row per round) |
| Is the scoring program alive | `Assert-PveEngine`, inside the functions | no way to ask | `bf engine VM` |
| Void a round | automatic when the scoring program is lost | none by hand: the row was typed | `bf void VM --reason "..."` |
| Replay | `Start-PveRound` on a played VM | the rule for the old protected VMs was only in the brief | `bf start VM` |

## After the score

| Action | Before | What was missing | Now |
|---|---|---|---|
| Results | `watch.ps1`, or read `results.ndjson` | no filter; rows hold the misses | `bf results [--kind --scenario --vm --since]` |
| Misses of one round | `results.ndjson`, `debug.html` | nothing stopped a look before the score | `bf misses VM` |
| Misses by type | `tools/misses.py` | - | `bf misses [--platform --by --since]` |
| What the audit missed | `tools/audit.py show, settle, backfill` | - | `bf coverage VM [--settle CHECK ANSWER]`, `bf coverage --backfill DAY` |
| Answer key | dot-source, `Save-PveAnswerKey` / `Save-PveLinuxAnswerKey` | ends the round when run too early | `bf key VM` |
| Look inside a VM | `tools/guest.ps1` | could show answers during a round | `bf guest VM SCRIPT` (after the score) |
| Delete a practice VM | dot-source, `Remove-PveVm` | the function checks name and pool; "is it scored" and the protected numbers were only in the brief | `bf delete VM` |
| Round log | edit the file | one had to remember it | written by `bf run`, `bf score`, `bf void`; `bf note "..."` |

## VMs, limits, templates

| Action | Before | What was missing | Now |
|---|---|---|---|
| Status | `watch.ps1`, the watchdog's `status`, `tmux capture-pane` | three places, no JSON | `bf status [--json]`, `bf watch` |
| Logs | wherever the shell wrote them | no fixed place | `bf logs JOB [-f]`, `bf jobs` |
| Wait for a step, stop it | an agent's own loop; kill the pwsh process | died with the session | `bf wait JOB`, `bf cancel JOB` |
| Snapshot | Proxmox web page or API | - | `bf snapshot VM NAME`, `bf snapshots VM` |
| Roll back | inside `Start-PveRound`, or the web page | - | `bf rollback VM` |
| Switch on or off | web page, `Stop-PveVm` | - | `bf power on|off VM` |
| Limits | read `pve.json` and the web page, add up | the split per side was in nobody's code | `bf limits`; checked before every build, start and power-on |
| Raise a limit | the owner, on the Proxmox host | - | not possible with `bf`, on purpose |
| Templates | dot-source, `New-PveTemplate`, `Complete-PveTemplate` and the Linux ones | only from pwsh | `bf template list|new|finish` |
| What the token sees | dot-source, `Get-PveInfo` | - | `bf cluster` |

## Who drives

| Action | Before | What was missing | Now |
|---|---|---|---|
| Whose turn it is | a sentence in the chat; `crew owner` on Grok's machine | nothing on the controllers knew it | `bf owner`, `bf claim`, `bf release`; checked before every change |
| Claude agent | `~/bf-watchdog/stop-agent`, `start-agent` | - | `bf agent status|stop|start` |
| Watchdog | its `status`, `touch PAUSE`, `events.ndjson` | - | `bf watchdog status|events|pause|resume` |
| Leave slots empty | `~/bf-watchdog/hold-slots` | - | `bf hold-slots "why" MINUTES`, `bf hold-slots off` |
| Takeover by Grok | four steps on three machines (grok-crew's PROCEDURE.md) | easy to forget one | `bf takeover --reason "..."` |
| Hand-back | the same, the other way round | - | `bf handback --reason "..."` |

## Upkeep

| Action | Before | What was missing | Now |
|---|---|---|---|
| Update the scripts or the toolkit | `git pull` on each controller | could change files under a running step | `bf update scripts`, `bf update toolkit` |
| New engine | `make dist`, copy by hand | the Makefile strips the Windows binaries, which Defender then removes | `bf update engine --platform P` |
| Tests | `tests/run-tests.sh` | - | `bf test [--only PART] [--on USER@HOST]` |
| Merge and publish | `git tag`, `git push`, by hand | the checks were in the brief; `simcheck.py` for the toolkit was a script of one agent | `bf publish REPO [--ref BRANCH] [--merge]` |
| Backups | `tools/backup/backup.ps1` on a Windows PC | no test restore as one command | `bf backup status|now|check|restore` |
| Dashboard | the service `bf-push` | - | `bf dashboard status|preview|restart` |
| The rules | in briefs and runbooks | each agent had to be told | `bf rules` |
| Who changed what | shell histories, the round log | - | `bf history` |
| Versions in use | `git log` in three folders, `sha256sum` | - | `bf versions` |
| Is a controller complete | trial and error | - | `bf doctor` |

## Not in `bf`

- **Raising a limit**, changing pools, tokens or firewall rules: the cluster owner's work on the Proxmox host.
- **Deleting anything else** than a finished practice VM: templates, snapshots alone, ISO files, round folders, results.
- **Writing the config or a fix** for you. `bf` shows the material and checks the syntax; the thinking is the player's.
- **Coach pages in the VM** (`/coach/debug`). The pipeline saves them after the score: `bf report VM debug`.
- **Installing the backup task, the dashboard service or the watchdog.** Done once; each has its own page.
