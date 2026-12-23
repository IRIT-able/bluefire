# bf in one page

`bf` runs every action of the practice pipeline: build a VM, play the round, score it, delete it. You need a shell, no AI.
`bf --help` lists the commands, `bf <command> --help` explains one. Everything it can do: [BF-INVENTORY.md](BF-INVENTORY.md).

## A round

On the controller of the side you play (Windows, or Linux and FreeBSD):

```bash
bf status                              # free slots, disk, your VMs, and the next command for each
bf scenarios --unplayed                # pick one
bf build SCENARIO                      # 10 to 30 minutes; prints a job number and the job goes on without you
bf wait                                # the newest job; close the terminal if you like, the job does not care
bf start VM --wait                     # revert, boot, press Start, forensics report, deep audit. The clock runs now
bf report VM                           # which files there are
bf report VM readme                    # then: questions, forensics, audit, deep
bf config VM --example > my.conf       # my.psd1 for Windows. Fill it in from what you read
bf config VM --check my.conf
bf run VM my.conf --wait               # fixes, waiting for the score, results row
bf misses VM                           # what you missed. Only now: before the score it is refused
bf delete VM                           # frees the slot and the disk
```

`VM` is the name `bf build` prints, like `bfl-debian12-demo-s123`. Add `--dry-run` to any command that changes something: it checks every
rule, shows what would run, and changes nothing.

## When something is in the way

| It says | Do |
|---|---|
| `the side belongs to the Claude agent` | `bf agent stop "why"`, then your command again. Give it back with `bf release` and `bf agent start "what is open"` |
| `the side is held by NAME` | ask them for `bf release`, or `bf claim --take "why"` |
| `no free slot` | wait for a round to end, or `bf power off VM` for a scored one |
| `... would hold N GB` | `bf delete` a scored one |
| `the round did not start`, `no score was recorded` | `bf logs`, then `bf start VM` or `bf score VM` again |
| a round is broken for good | `bf void VM --reason "why"` |
| `cannot check` | Proxmox or a controller did not answer. Nothing was changed; try again |
| `unknown whether it started` | the connection was lost. `bf jobs` shows it; the same command again is safe for an hour |

`bf rules` lists what it never does, whoever asks: no fourth VM, no scenario contents before the score, no delete of an unfinished or
foreign VM, no force push.

## Install

Python 3.9 or newer, nothing else. bf has its own checkout, so that updating it never touches the one that plays the rounds.

```bash
git clone https://github.com/IRIT-able/bluefire.git ~/bf-cli
mkdir -p ~/.local/bin ~/.config/bluefire && ln -sfn ~/bf-cli/lab/proxmox/bf ~/.local/bin/bf
bf doctor
```

**On a controller** no settings are needed when the pipeline is in `~/bluefire`, the blind tree in `~/bf-round`, the toolkit in
`~/cp-linux-hardening` and the watchdog in `~/bf-watchdog`. `bf` learns its side from the pool in `pve.json`. Other places go into
`~/.config/bluefire/bf.json`, `state` only there; the settings are in [`bf.example.json`](../lab/proxmox/bf.example.json).

**On any other machine** (Grok's VM, a PC) `~/.config/bluefire/bf.json` names the controllers, as ssh knows them:

```json
{ "remotes": { "windows": { "ssh": "HOST-OF-THE-WINDOWS-SIDE" }, "linux": { "ssh": "HOST-OF-THE-LINUX-SIDE" } } }
```

The same commands then work from there. `bf` finds the side from the VM or scenario name; where it cannot, it asks for `--side`.
On Windows, call it as `python lab\proxmox\bf`.

**Update:** `git -C ~/bf-cli pull`. **Remove:** delete `~/bf-cli`, `~/.local/bin/bf` and `~/.local/state/bf`.
