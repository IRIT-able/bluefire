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
    ('publish', 'Publishing saves the old main as a tag archive/<date>-<commit> first, never forces a push, and stops on private or binary files, names, texts and look-alikes of blind scenarios (it needs those of both sides), secrets and AI credit.'),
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


# ---------------------------------------------------------------- what may become public
# A binary cannot be read for secrets or blind names, so none is published, except these by name: two empty do-nothing programs the checks use.
PUBLIC_BINARIES = (re.compile(r'internal/checks/assets/noop\.(exe|so)'),)
EXAMPLE = re.compile(r'(^|[._-])(example|sample)([._-]|$)', re.I)

# Folders and file names by their stem, so that a copy (rounds-old/, pve.json.bak, results.csv) is caught as well.
_AFTER = r'([._ ~-][^/]*)?'
PRIVATE_FOLDERS = [(re.compile(rf'(^|/)({rx}){_AFTER}/', re.I), what) for rx, what in (
    ('rounds', 'round folders'), ('vms', 'VM records'), ('coach-keys?', 'answer keys'), ('installers', 'installers'), ('debs', 'packages'), ('dist|bin', 'built binaries'),
    ('scenarios-hand', 'hand-made scenarios with answers'), ('state', 'the state folder of bf'), ('jobs', 'job logs'))]
PRIVATE_FILES = [(re.compile(rf'(^|/)({rx})$', re.I), what) for rx, what in (
    (rf'practice-vms{_AFTER}', 'student password'), (r'results([._-][^/]*)?\.(ndjson|jsonl?|csv|tsv|txt|db|xlsx?)[^/]*', 'results'), (r'[^/]*\.ndjson[^/]*', 'results or events'),
    (rf'(audit-backfill|audit-coverage|audit-check){_AFTER}', 'audit results'), (r'(debug|[^/]*key)\.html?[^/]*', 'answer key'), (r'[^/]*\.key(\.(html?|txt|pdf|md|old|bak)[^/]*)?', 'a key'),
    (r'(score|round|owner|job)\.json[^/]*|cp-(log|errors)[^/]*\.txt|(recon|audit|forensics|run)\.out|(forensics|audit)-rerun\.txt|toolkit-(played|delivered)\.txt', 'files of a real round'),
    (r'vms\.json[^/]*', 'VM records'), (r'pve[^/]*\.(json|env)[^/]*', 'pipeline settings or credentials of one host'), (r'bf\.json[^/]*', 'bf settings of one host'), (r'backup\.json[^/]*', 'backup settings'),
    (rf'held-out{_AFTER}', 'held-out scenarios'), (rf'bluefire-round-log{_AFTER}|TASK-[0-9][^/]*', 'operator notes'),
    (rf'\.?(credentials?|git-credentials|netrc|pgpass)(?!\.(py|go|ps1|sh|md)$){_AFTER}|\.?(auth|tokens?|secrets?)\.(json|txt|ya?ml|toml|env)[^/]*|id_(rsa|dsa|ecdsa|ed25519|bluefire)[^/]*|(?:[^/]*\.)?env(\.[^/]*)?', 'credentials'),
    (r'[^/]*\.(pem|pfx|p12|ppk|jks|keystore|kdbx|crt|cer|der)(\.[^/]*)?', 'a key or certificate'), (r'[^/]*\.(db|sqlite3?|db-(wal|shm|journal))(\.[^/]*)?', 'a database'),
    (r'[^/]*(\.(bak|old|orig|rej|sw[op])|~)', 'a leftover copy'), (r'[^/]*\.log', 'a log'),
    (r'[^/]*\.(iso|img|qcow2|vmdk|vhdx?|msi|msp|cab|exe|dll|sys|so|a|o|deb|rpm|apk|jar|zip|7z|rar|tar|t?gz|t?xz|t?bz2?|zst|lz4)', 'an archive, program or image'))]
PRIVATE_PATHS = [(re.compile(r'(^|/)configs/bf-', re.I), 'config of a real round')]
MAGIC = (b'PK\x03\x04', b'PK\x05\x06', b'\x1f\x8b', b'BZh', b'\xfd7zXZ', b'7z\xbc\xaf', b'Rar!', b'\x28\xb5\x2f\xfd', b'\x04\x22\x4d\x18', b'MSCF', b'!<arch>', b'\xed\xab\xee\xdb', b'MZ', b'\x7fELF',
         b'\xfe\xed\xfa', b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'SQLite format 3', b'%PDF-', b'\xd0\xcf\x11\xe0')

# Credit for an AI tool: a trailer, an author, a "made with" line or a link to a session. Naming a tool in a sentence is fine.
AI = r'(claude|anthropic|grok|x\.?ai|chat-?gpt|gpt-?[0-9][\w.]*|openai|codex|copilot|cursor(?: ?agent)?|cursoragent|gemini|devin|aider|windsurf|llama|mistral|deepseek|qwen)'
_VERB = r'(generated|written|created|made|built|authored|co-?authored|assisted|produced|developed|coded|drafted|composed|powered|pair[- ]programmed)'
AI_CREDIT = [re.compile(rx, re.I | re.M) for rx in (
    rf'^\W*[a-z][a-z-]*-(?:by|with|using|session|agent|model|tool)\s*:.*(?<![\w-]){AI}(?![\w-])',       # Co-authored-by: Grok, Assisted-by: Claude Code
    rf'^\W*{AI}(?:[- ](?:code|agent|cli))?[- ](?:session|conversation|chat|thread|transcript|run|link|url|id)\s*:',      # Claude-Session: ...
    r'https?://(?:www\.)?(?:claude\.ai/(?:code|chat|share|public)|chatgpt\.com/(?:c|s|g|codex|share)|chat\.openai\.com|grok\.com/(?:chat|share|c)|(?:g\.co|gemini\.google\.com)/|cursor\.com/agents|claude\.com/claude-code)',
    r'(?:noreply@anthropic|cursoragent@cursor|noreply@openai|noreply@x)\.(?:com|ai)|@(?:anthropic\.com|x\.ai|openai\.com)>',
    rf'^\W*(?:this (?:file|page|script|document|doc|text|code|commit|change|test)s? (?:was|is|were|has been) )?(?:\w+ly )?{_VERB} (?:with|by|using|in)(?: the)?(?: help of| help from)? \W*{AI}(?![\w-])')]
AI_CREDIT_IN_MESSAGE = re.compile(rf'\b{_VERB} (?:with|by|using)(?: the)?(?: help of| help from)? \W*{AI}(?![\w-])', re.I)
AI_AUTHOR = re.compile(rf'(?<![a-z0-9]){AI}(?![a-z0-9])', re.I)

LOOK_ALIKE = 0.6                     # a text of the toolkit that is this close to a blind scenario's question was written with that scenario open
SAME_SCENARIO = 0.5                  # a file with this share of a blind scenario's own lines is a copy of it


def private_name(path):
    """Why a file with this path is never published, or None."""
    if any(rx.fullmatch(path) for rx in PUBLIC_BINARIES):
        return None
    name = path.rsplit('/', 1)[-1]
    for rx, what in PRIVATE_FOLDERS + PRIVATE_PATHS:
        if rx.search(path):
            return what
    for rx, what in PRIVATE_FILES:
        if rx.search(path) and not (EXAMPLE.search(name) and ('settings' in what or name.startswith('.env'))):
            return what
    return None


def not_text(path, data):
    """Why the content cannot be checked, or None. Nothing is decoded to have a look: what is not plain UTF-8 is refused."""
    if any(rx.fullmatch(path) for rx in PUBLIC_BINARIES):
        return None
    if data.startswith(MAGIC) or data[257:262] == b'ustar':
        return 'an archive, program or document that cannot be checked'
    if data.startswith((b'\xff\xfe', b'\xfe\xff')) or b'\0' in data:
        return 'not plain text (binary, or text in UTF-16), so it cannot be checked'
    try:
        data.decode('utf-8')
    except UnicodeDecodeError:
        return 'not UTF-8 text, so it cannot be checked'
    return None


def credits_ai(text, message=False):
    return any(rx.search(text) for rx in AI_CREDIT) or message and bool(AI_CREDIT_IN_MESSAGE.search(text))
