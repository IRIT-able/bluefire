"""Exit codes, errors, settings and small helpers shared by every part of bf."""
import contextlib
import datetime
import json
import os
import re
import subprocess
import time

try:
    import fcntl
except ImportError:                 # a Windows PC: it only forwards commands and runs backups, so it takes no locks
    fcntl = None

# Exit codes: part of the interface. Never change what a number means.
OK, FAILED, USAGE, REFUSED, LOCKED, NOT_FOUND, CANNOT_CHECK, STILL_RUNNING, VOID = range(9)
EXIT_CODES = {
    OK: 'done, or the answer is yes',
    FAILED: 'it ran and failed, it is unknown whether it ran, or the answer is no; this is the only failure that may have changed something',
    USAGE: 'wrong arguments, or a confirmation (--yes) is missing; nothing was changed',
    REFUSED: 'a rule forbids it; nothing was changed',
    LOCKED: 'somebody else drives this side, or this VM is already being worked on; nothing was changed',
    NOT_FOUND: 'no such VM, job, scenario, round or file; nothing was changed',
    CANNOT_CHECK: 'Proxmox, a controller or a file could not be read, so a rule could not be checked; nothing was changed',
    STILL_RUNNING: 'bf wait gave up waiting; the job goes on',
    VOID: 'the round ended as void: no score',
}


class BfError(Exception):
    """Ends a command. rule: the name of the rule that refused (see `bf rules`). hint: what to do next."""
    def __init__(self, code, message, hint='', rule=''):
        super().__init__(message)
        self.code, self.message, self.hint, self.rule = code, message, hint, rule

    def as_dict(self):
        d = dict(kind={USAGE: 'usage', REFUSED: 'refused', LOCKED: 'locked', NOT_FOUND: 'not_found', CANNOT_CHECK: 'cannot_check',
                       STILL_RUNNING: 'still_running', VOID: 'void'}.get(self.code, 'failed'), message=self.message)
        if self.hint:
            d['hint'] = self.hint
        if self.rule:
            d['rule'] = self.rule
        return d


def refused(rule, message, hint=''):
    return BfError(REFUSED, message, hint, rule)


def halfway(e, done):
    """The same error, but something was changed before it. Codes 2 to 6 promise that nothing was, so it becomes FAILED."""
    return BfError(FAILED, f'{done}, but then: {e.message}', e.hint, e.rule)


# ---------------------------------------------------------------- settings
DEFAULTS = {
    'side': None,                                    # windows | linux on a controller; null = this machine forwards to the controllers
    'remotes': {},                                   # {"windows": {"ssh": "<ssh host>"}, "linux": {"ssh": "<ssh host>"}} on any other machine
    'remoteBf': '~/.local/bin/bf',                   # where bf is on the controllers
    'checkout': '~/bluefire',                        # the bluefire checkout whose pve.ps1 / pvel.ps1 play the rounds
    'blind': '~/bf-round',                           # the blind tree: scenarios/, dist/, installers/, coach-keys/
    'toolkit': '~/cp-linux-hardening',               # local toolkit checkout (overlays, copied branches)
    'toolkitBranch': None,                           # toolkit branch the rounds play; null = what the pipeline scripts choose
    'watchdog': '~/bf-watchdog',
    'roundLog': '~/bluefire-round-log.md',
    'crew': '~/.local/bin/crew',                     # grok-crew, where it is installed
    'state': '~/.local/state/bf',                    # jobs, the owner record, history
    'backup': None,                                  # folder with backup.ps1, on the PC that makes the backups
    'blindNames': [],                                # more folders with blind scenarios, for the check before publishing
}
MAIN_CONFIG = '~/.config/bluefire/bf.json'
CREDENTIAL_FILES = ('~/.config/bluefire/pve.env', '~/.config/pve/pve.env')
CREDENTIALS = ('PVE_HOST', 'PVE_TOKEN_ID', 'PVE_TOKEN_SECRET')


def home(p):
    return os.path.normpath(os.path.expanduser(p)) if p else p


class Config:
    """bf.json over the defaults. The side comes from bf.json, or from the pool in the checkout's pve.json."""
    def __init__(self, path=None):
        self.path = home(path or os.environ.get('BF_CONFIG') or MAIN_CONFIG)
        d = dict(DEFAULTS)
        if os.path.exists(self.path):
            try:
                given = read_json(self.path)
            except (OSError, ValueError) as e:
                raise BfError(USAGE, f'cannot read {self.path}: {e}')
            if not isinstance(given, dict):
                raise BfError(USAGE, f'{self.path} is not a JSON object')
            unknown = sorted(set(given) - set(d))
            if unknown:                              # a typo must not silently fall back to a default
                raise BfError(USAGE, f'{self.path}: unknown setting {", ".join(unknown)}', 'known settings: ' + ', '.join(sorted(d)))
            d.update(given)
        self.remotes, self.toolkit_branch, self.remote_bf = d['remotes'], d['toolkitBranch'], d['remoteBf']
        self.checkout, self.blind, self.toolkit = home(d['checkout']), home(d['blind']), home(d['toolkit'])
        self.watchdog, self.round_log, self.crew = home(d['watchdog']), home(d['roundLog']), home(d['crew'])
        self.state, self.backup = home(d['state']), home(d['backup'])
        self.blind_names = [home(x) for x in d['blindNames']]
        self.pve_dir = os.path.join(self.checkout, 'lab', 'proxmox')
        self.code_dir = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))          # lab/proxmox of bf's own copy
        self.results = os.environ.get('BF_RESULTS') or os.path.join(self.pve_dir, 'results.ndjson')
        self.held_out = os.path.join(self.pve_dir, 'held-out.txt')
        self.pve = {}
        with contextlib.suppress(OSError, ValueError):
            p = read_json(os.path.join(self.pve_dir, 'pve.json'))
            self.pve = p if isinstance(p, dict) else {}
        self.side = d['side']
        if not self.side and not self.remotes:
            self.side = {'colby-pool': 'windows', 'colby-linux': 'linux'}.get(self.pve.get('pool'))
        if self.side not in (None, 'windows', 'linux'):
            raise BfError(USAGE, f"{self.path}: side is '{self.side}', it can only be windows or linux")
        if self.side:
            self.check_state()

    def check_state(self):
        """One owner record and one lock per controller: a settings file named with BF_CONFIG cannot bring its own."""
        usual, state = home(MAIN_CONFIG), DEFAULTS['state']
        if self.path == usual:
            return
        with contextlib.suppress(OSError, ValueError, AttributeError):
            state = read_json(usual).get('state') or state
        if os.path.realpath(self.state) != os.path.realpath(home(state)):
            raise BfError(USAGE, f'{self.path} has another state folder than this controller uses ({home(state)}): that would be a second owner and a second lock for the same side',
                          'leave "state" out of it, or set it in ' + usual)

    @property
    def exe(self):
        return os.path.join(self.blind, 'dist', 'linux', 'bluefire')

    @property
    def scenarios(self):
        return os.path.join(self.blind, 'scenarios')


def credentials():
    """PVE_* from the environment, or from the file the controllers keep them in. Used for requests, never shown or stored."""
    env = {k: os.environ[k] for k in CREDENTIALS if os.environ.get(k)}
    for f in CREDENTIAL_FILES:
        if len(env) == len(CREDENTIALS):
            break
        with contextlib.suppress(OSError):
            with open(home(f), encoding='utf-8') as h:
                for line in h:
                    m = re.match(r'\s*(?:export\s+)?(PVE_\w+)=(.*)', line)
                    if m and m.group(1) in CREDENTIALS:
                        env.setdefault(m.group(1), m.group(2).strip().strip('"\''))
    return env


# ---------------------------------------------------------------- helpers
def read_json(path):
    with open(path, encoding='utf-8-sig', errors='replace') as f:
        return json.load(f)


def write_atomic(path, text, mode=0o600):
    """Write, then rename: a reader never sees half a file."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f'{path}.{os.getpid()}.tmp'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    os.replace(tmp, path)


def append_line(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, mode)
    with os.fdopen(fd, 'a', encoding='utf-8', newline='\n') as f:
        f.write(text.rstrip('\n') + '\n')


def utc(t=None):
    return datetime.datetime.fromtimestamp(time.time() if t is None else t, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def epoch(s):
    """ISO time (PowerShell writes seven decimals) -> seconds, or None."""
    if not isinstance(s, str) or not s:
        return None
    try:
        d = datetime.datetime.fromisoformat(re.sub(r'(\.\d{6})\d+', r'\1', s.replace('Z', '+00:00')))
        return (d if d.tzinfo else d.astimezone()).timestamp()
    except ValueError:
        return None


def ago(t):
    if not t:
        return '?'
    s = max(0, int(time.time() - t))
    return f'{s} s' if s < 90 else f'{s // 60} min' if s < 5400 else f'{s // 3600} h {s % 3600 // 60} min' if s < 172800 else f'{s // 86400} days'


def run(argv, timeout=60, cwd=None, env=None, stdin=None):
    """-> (exit code, stdout, stderr). A missing program or a timeout is an exit code too, not an exception."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout, cwd=cwd, env=env,
                           input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL)
        return r.returncode, r.stdout, r.stderr
    except FileNotFoundError:
        return 127, '', f'{argv[0]} is not installed here'
    except subprocess.TimeoutExpired:
        return 124, '', f'{argv[0]} did not finish within {timeout} s'


@contextlib.contextmanager
def file_lock(path, wait=20):
    """One bf at a time decides and registers work, so that two commands cannot both take the last slot."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'a') as h:
        end = time.monotonic() + wait
        while fcntl:
            try:
                fcntl.flock(h, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > end:
                    raise BfError(LOCKED, 'another bf command is still being checked; try again in a moment') from None
                time.sleep(.1)
        yield


def table(rows, head):
    """Plain text columns; the last column is never cut."""
    rows = [[('' if c is None else str(c)) for c in r] for r in rows]
    if not rows:
        return ''
    w = [max(len(r[i]) for r in rows + [head]) for i in range(len(head))]
    return '\n'.join('  '.join(c.ljust(w[i]) if i < len(r) - 1 else c for i, c in enumerate(r)).rstrip() for r in [head] + rows)
