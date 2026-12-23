"""The rules of the pipeline, as code: what may be deleted, how many VMs may run, how much disk each side has, which VMs are off limits.

Nothing here reads a file or asks Proxmox: every function gets the facts and either returns or raises. The numbers are constants on
purpose. pve.json can make a limit smaller, never larger, and no option or setting of bf changes them.
"""
import re

from .core import BfError, CANNOT_CHECK, USAGE, refused


class Side:
    def __init__(self, name, pool, prefix, disk_gb, script, clone_gb):
        self.name, self.pool, self.prefix, self.disk_gb, self.script, self.clone_gb = name, pool, prefix, disk_gb, script, clone_gb


SIDES = {
    'windows': Side('windows', 'colby-pool', 'bf-', 350, 'pve.ps1', {'ws2022': 32, 'win11': 40}),
    'linux': Side('linux', 'colby-linux', 'bfl-', 250, 'pvel.ps1', {}),
}
LINUX_CLONE_GB = 25
RUNNING_PER_SIDE = 3
TOTAL_DISK_GB = 600
# By number, because a number is what Proxmox deletes. A new VM that gets one of these numbers is refused too, which is the safe way round.
NEVER_DELETE = (118, 135, 137, 139, 145, 150)
REPLAY_ONLY = (118, 137)             # may be replayed, after a prereplay-* snapshot of their present state
HANDS_OFF = (135, 139, 145, 150)     # nothing at all

RULES = [
    ('owner', 'One operator per side. The Claude agent (the one in tmux session pipeline, nobody else can use its name) holds a side until `bf agent stop`; then the first operator who changes something holds it until `bf release`.'),
    ('one-step', 'One step at a time per VM.'),
    ('slots', f'At most {RUNNING_PER_SIDE} running VMs per side, counting builds, starts and template work that are not up yet.'),
    ('one-row', 'One results row per round. A void round never gets a score, and the fixes run once per round.'),
    ('disk', f'Declared disk, stopped VMs and templates included: Windows {SIDES["windows"].disk_gb} GB, Linux {SIDES["linux"].disk_gb} GB, {TOTAL_DISK_GB} GB together.'),
    ('no-raise', 'No command, option or setting raises a limit. pve.json can only lower one.'),
    ('pools', 'Only the pools colby-pool (Windows) and colby-linux (Linux, FreeBSD).'),
    ('delete', 'Delete only a VM that this pipeline recorded, that is not a template, whose name and number match the record in Proxmox right now, '
               'and that is scored (with its report files saved), void or failed. Its snapshots go with it. There is no command to delete anything else.'),
    ('protected', f'Never delete VMs {", ".join(map(str, NEVER_DELETE))}. VMs {" and ".join(map(str, REPLAY_ONLY))} may be replayed after a prereplay snapshot; the others are not touched at all.'),
    ('blind', "No command prints a scenario's contents, answers, key or what a build plants before that round is scored, nor while the scenario is being played again. Held-out scenarios: never the misses."),
    ('public', 'Scenarios that are in the public scenarios/ folder are not built.'),
    ('publish', 'Publishing saves the old main as a tag archive/<date>-<commit> first, never forces a push, and stops on forbidden files, blind names, secrets and AI attribution.'),
    ('secrets', 'Credentials and coach passphrases are never printed.'),
]

NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,99}')


def check_name(name, what='name'):
    """Names go into file paths and PowerShell commands: letters, digits and dashes only."""
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise BfError(USAGE, f'{what} {name!r} is not valid: letters, digits and dashes only')
    return name


def check_untouched(vmid):
    if vmid in HANDS_OFF:
        raise refused('protected', f'VM {vmid} is off limits: it is not started, changed or deleted')


def check_replay_snapshot(vmid, snapshots):
    if vmid in REPLAY_ONLY and not any(s.startswith('prereplay-') for s in snapshots):
        raise refused('protected', f'VM {vmid} may only be replayed when its present state is kept in a prereplay snapshot',
                      'make one first: bf snapshot <vm> prereplay-<date>')


def lower(limit, mirrored):
    """The smaller of the rule and what pve.json says; anything that is not a positive number is ignored."""
    return min(limit, mirrored) if isinstance(mirrored, (int, float)) and not isinstance(mirrored, bool) and mirrored > 0 else limit


def check_slot(running, starting, mirrored=None):
    cap = lower(RUNNING_PER_SIDE, mirrored)
    if len(running) + len(starting) >= cap:
        raise refused('slots', f'no free slot: {len(running)} running ({", ".join(running) or "none"}), {len(starting)} starting; at most {cap} per side',
                      'wait for a round to end and shut its VM down (bf power off <vm>), or delete a scored one')


def check_disk(side, used_gb, need_gb, coming_gb=0, other_gb=None, mirrored=None):
    """used: this pool now. coming: builds whose VM is not made yet. other: the other pool, or None when this token cannot see it."""
    cap, total = SIDES[side].disk_gb, lower(TOTAL_DISK_GB, mirrored)
    want = used_gb + coming_gb + need_gb
    if want > cap + .5:
        raise refused('disk', f'{SIDES[side].pool} would hold {want:.0f} GB (now {used_gb:.0f}, starting {coming_gb:.0f}, new {need_gb:.0f}); its share is {cap} GB',
                      'delete a scored or failed VM first (bf status shows which can go)')
    if other_gb is not None and want + other_gb > total + .5:
        raise refused('disk', f'both pools together would hold {want + other_gb:.0f} GB; the limit is {total:.0f} GB')


def check_delete(side, name, record, live, outcome, missing_files=()):
    """record: the pipeline's vms/<name>.json. live: Proxmox's answer right now, or None when the VM is gone. outcome: scored, void, failed or anything else."""
    pool = SIDES[side].pool
    if not record:
        raise refused('delete', f'{name} is not a VM this pipeline recorded', 'bf status lists the ones it did')
    if record.get('name') != name:
        raise refused('delete', f"the record file of {name} says it is '{record.get('name')}'")
    vmid = record.get('vmid')
    if not isinstance(vmid, int) or isinstance(vmid, bool) or vmid <= 0:
        raise refused('delete', f'the record of {name} has no VM number')
    if vmid in NEVER_DELETE:
        raise refused('protected', f'VM {vmid} is on the list of VMs that are never deleted')
    if live is not None:
        if live.get('vmid') != vmid:
            raise refused('delete', f"Proxmox answered for VM {live.get('vmid')}, not {vmid}")
        if not live.get('name') or live.get('pool') is None or live.get('template') is None:
            raise BfError(CANNOT_CHECK, f'Proxmox did not say what VM {vmid} is; nothing was deleted', 'try again in a minute', 'delete')
        if live['template']:
            raise refused('delete', f'VM {vmid} is a template')
        if live['name'] != name:
            raise refused('delete', f"VM {vmid} is now '{live['name']}', not {name}: numbers get reused")
        if live['pool'] != pool:
            raise refused('delete', f"VM {vmid} is in pool '{live['pool']}', not {pool}")
    if outcome not in ('scored', 'void', 'failed'):
        raise refused('delete', f'{name} is {outcome}: only a scored, void or failed VM may be deleted',
                      'start it again (bf start), finish the round (bf run, bf score) or end it without a score (bf void)')
    if outcome == 'scored' and missing_files:
        raise refused('delete', f'the round of {name} is scored, but its saved files are missing or empty: {", ".join(missing_files)}', 'put them back from a backup (bf backup restore --to DIR), or keep the VM')
