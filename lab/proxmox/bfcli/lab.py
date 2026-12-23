"""What is there now: the pipeline's own files (VM records, results, round folders) and Proxmox. Everything here only reads."""
import glob
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request

from .core import BfError, CANNOT_CHECK, NOT_FOUND, credentials, epoch, read_json
from .rules import LINUX_CLONE_GB, SIDES, check_name

# The records also hold the coach passphrase and build error text (which names what was planted). Only these fields ever leave this file.
RECORD_FIELDS = ('name', 'vmid', 'os', 'scenario', 'seed', 'status', 'phase', 'phaseAt', 'created', 'buildMinutes', 'round')
RECORD_TEXT = ('name', 'os', 'scenario', 'status', 'phase', 'phaseAt', 'created', 'round')
ROW_FIELDS = ('ts', 'name', 'scenario', 'seed', 'os', 'score', 'max', 'pct', 'points', 'penalties', 'found', 'scored', 'missCount', 'roundKind', 'replay',
              'heldOut', 'void', 'voidReason', 'timeUp', 'roundSec', 'runSec', 'scriptsCommit', 'toolkitCommit', 'overlay', 'auditComplete', 'note')


class Proxmox:
    """GET requests with the token this machine already has. It has no way to change anything: changes go through pve.ps1 / pvel.ps1."""
    def __init__(self, cfg, timeout=15):
        self.cfg, self.timeout = cfg, timeout
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE                       # the cluster's own certificate, as in pve.ps1

    def get(self, path):
        """The answer; None when Proxmox says that it does not exist or is not ours. Raises CANNOT_CHECK when it cannot be asked."""
        c = credentials()
        if len(c) < 3:
            raise BfError(CANNOT_CHECK, 'no Proxmox credentials here (PVE_HOST, PVE_TOKEN_ID, PVE_TOKEN_SECRET)', 'bf doctor says what is missing')
        host = c['PVE_HOST'] if re.match('https?://', c['PVE_HOST']) else f"https://{c['PVE_HOST']}:8006"
        r = urllib.request.Request(host.rstrip('/') + '/api2/json' + path, headers={'Authorization': f"PVEAPIToken={c['PVE_TOKEN_ID']}={c['PVE_TOKEN_SECRET']}"})
        why = ''
        for i in range(3):
            if i:
                time.sleep(2)
            try:
                with urllib.request.urlopen(r, timeout=self.timeout, context=self.ctx) as h:
                    return json.load(h).get('data')
            except urllib.error.HTTPError as e:
                if e.code == 401:
                    raise BfError(CANNOT_CHECK, 'Proxmox does not accept the token') from None
                if e.code in (403, 404) or 'does not exist' in str(e.reason):
                    return None
                why = f'HTTP {e.code}'
            except (OSError, ValueError) as e:
                why = type(e).__name__
        raise BfError(CANNOT_CHECK, f'Proxmox does not answer ({why})', 'nothing was changed; try again in a minute')

    @property
    def node(self):
        n = self.cfg.pve.get('node')
        if not n:
            raise BfError(CANNOT_CHECK, f'no node in {self.cfg.pve_dir}/pve.json')
        return f'/nodes/{n}'

    def vms(self):
        """Every VM this token sees, by number: vmid, name, pool, status, template, gb."""
        out = {}
        for r in self.get('/cluster/resources?type=vm') or []:
            if r.get('type', 'qemu') == 'qemu' and r.get('vmid'):
                out[int(r['vmid'])] = dict(vmid=int(r['vmid']), name=r.get('name') or '', pool=r.get('pool'), status=r.get('status') or 'unknown',
                                           template=bool(r.get('template')), gb=(r.get('maxdisk') or 0) / 2**30)
        if not out:                                                 # the templates are always there: an empty list is a missing answer
            raise BfError(CANNOT_CHECK, 'Proxmox listed no VM at all, not even the templates')
        return out

    def live(self, vmid):
        """One VM as Proxmox has it right now, or None when it is gone. The name and template flag come from its own configuration,
        because the cluster list can be ten seconds old."""
        row = self.vms().get(vmid)
        c = self.get(f'{self.node}/qemu/{vmid}/config')
        if c is None:
            if row is None:
                return None
            raise BfError(CANNOT_CHECK, f'Proxmox lists VM {vmid} but does not show its configuration')
        return dict(vmid=vmid, name=c.get('name') or '', template=bool(int(c.get('template') or 0)), pool=row and row['pool'], status=row and row['status'])

    def snapshots(self, vmid):
        s = self.get(f'{self.node}/qemu/{vmid}/snapshot')
        if s is None:
            raise BfError(CANNOT_CHECK, f'cannot read the snapshots of VM {vmid}')
        return [dict(name=x['name'], time=x.get('snaptime')) for x in s if x.get('name') != 'current']


# ---------------------------------------------------------------- the pipeline's files
def record(cfg, name):
    """One VM record, listed fields only, or None."""
    check_name(name, 'VM name')
    f = os.path.join(cfg.pve_dir, 'vms', f'{name}.json')
    if not os.path.exists(f):
        return None
    for i in range(3):                                              # it is replaced while a step runs
        try:
            raw = read_json(f)
            break
        except (OSError, ValueError):
            time.sleep(.2)
    else:
        raise BfError(CANNOT_CHECK, f'cannot read the record of {name}')
    v = {k: raw.get(k) for k in RECORD_FIELDS} if isinstance(raw, dict) else dict(vmid='')
    if isinstance(v['vmid'], str) and re.fullmatch('[0-9]{1,9}', v['vmid']):
        v['vmid'] = int(v['vmid'])
    if not isinstance(v['vmid'], (int, type(None))) or isinstance(v['vmid'], bool) or not all(isinstance(v.get(k), (str, type(None))) for k in RECORD_TEXT):
        raise BfError(CANNOT_CHECK, f'the record of {name} is not a VM record: a field has the wrong type', f'look at {f}')
    v['phase'] = v['phase'] or ''
    return v


def records(cfg):
    out = []
    for f in sorted(glob.glob(os.path.join(cfg.pve_dir, 'vms', '*.json'))):
        n = os.path.basename(f)[:-5]
        try:
            v = record(cfg, n)
        except BfError:
            v = dict.fromkeys(RECORD_FIELDS, None) | dict(name=n, status='unreadable', phase='')
        if v:
            out.append(v)
    return out


def need_record(cfg, name):
    v = record(cfg, name)
    if not v:
        raise BfError(NOT_FOUND, f'no practice VM {name} on the {cfg.side} side', 'bf status lists them')
    return v


def results(cfg):
    """results.ndjson as dicts, oldest first. A broken line is skipped, as in Get-PveResultRows."""
    out = []
    try:
        with open(cfg.results, encoding='utf-8-sig', errors='replace') as f:
            for line in f:
                try:
                    r = json.loads(line.lstrip('\ufeff'))
                except ValueError:
                    continue
                if isinstance(r, dict):
                    out.append(tidy(r))
    except FileNotFoundError:
        pass
    except OSError as e:
        raise BfError(CANNOT_CHECK, f'cannot read {cfg.results}: {e.strerror}')
    return out


ROW_TEXT = ('ts', 'name', 'scenario', 'os', 'dir', 'note', 'roundKind', 'voidReason', 'scriptsCommit', 'toolkitCommit')
ROW_NUMBERS = ('score', 'max', 'pct', 'points', 'penalties', 'found', 'scored', 'missCount', 'roundSec', 'runSec')


def tidy(row):
    """A field of the wrong type is as good as missing: one odd line must not stop every command."""
    for keys, kind in ((ROW_TEXT, str), (ROW_NUMBERS, (int, float)), (('misses',), list), (('auditCoverage',), dict)):
        for k in keys:
            if k in row and (not isinstance(row[k], kind) or isinstance(row[k], bool)):
                row[k] = None
    return row


def is_scored(row):
    """The same test as Get-PveScoredRows in pve.ps1."""
    return row.get('max') is not None and not row.get('void') and not row.get('buildFailed') and not row.get('invalid') and row.get('host') != 'other'


def base(path):
    return re.split(r'[\\/]', str(path or '').rstrip('\\/'))[-1]


def rows_of(rows, rec):
    """The results of this very VM: the same name, and not older than the VM (a name can come back with a rebuilt image)."""
    born = epoch(rec.get('created')) or 0
    return [r for r in rows if r.get('name') == rec['name'] and (epoch(r.get('ts')) or 0) >= born - 60]


def rows_of_round(rows, folder):
    """Every row of one round folder, void rows included."""
    return [r for r in rows if folder and base(r.get('dir')) == base(folder)]


SETTLING = re.compile(r'settling|ending the round', re.I)
NOT_STARTED = 'not started'                 # a start (or replay start) that failed or was stopped: the phase says how far it came


def outcome(rec, rows):
    """Where a VM is, in a word or two: building, unplayed, not started, in a round, scored, void, failed or unknown."""
    st, ph = rec.get('status'), rec.get('phase') or ''
    if st in ('failed', 'timeout'):
        return 'failed'
    if st == 'building':
        return 'building'
    mine = rows_of(rows, rec)
    resting = not ph or re.search(r'\bvoid\b', ph, re.I)
    if st == 'ready' and not ph and not mine:
        return 'unplayed'
    if st == 'playing' or not resting:
        # The start functions set the phase first and the status last. Until then the record still points at the round before.
        return NOT_STARTED if st in ('ready', 'played') and not SETTLING.search(ph) else 'in a round'
    if mine and st == 'played':
        return 'scored' if is_scored(mine[-1]) else 'void' if mine[-1].get('void') else 'unknown'
    return 'unknown'


def round_dirs(cfg, name):
    """This VM's round folders, oldest first."""
    rx = re.compile(re.escape(name) + r'-\d{8}-\d{6}')
    return sorted(d for d in glob.glob(os.path.join(cfg.pve_dir, 'rounds', glob.escape(name) + '-*')) if rx.fullmatch(os.path.basename(d)))


def find_round(cfg, what):
    """A VM name (its newest round) or a round folder's name -> the folder."""
    check_name(what, 'round')
    d = os.path.join(cfg.pve_dir, 'rounds', what)
    if re.search(r'-\d{8}-\d{6}$', what) and os.path.isdir(d):
        return d
    all_ = round_dirs(cfg, what)
    if not all_:
        raise BfError(NOT_FOUND, f'no round of {what}', 'bf results lists the rounds')
    return all_[-1]


def missing_files(rec, rows):
    """What a scored round must have on disk before its VM may go."""
    mine = rows_of(rows, rec)
    d = (mine[-1].get('dir') if mine else '') or ''
    return [f for f in ('score.json', 'readme.txt') if not (os.path.isfile(os.path.join(d, f)) and os.path.getsize(os.path.join(d, f)))]


def held_out(cfg):
    try:
        with open(cfg.held_out, encoding='utf-8-sig') as f:
            return {x.strip() for x in f if x.strip()}
    except FileNotFoundError:
        return set()


def scenario_names(cfg):
    try:
        return sorted(f[:-5] for f in os.listdir(cfg.scenarios) if f.endswith('.yaml'))
    except OSError:
        return []


def public_names(cfg):
    try:
        return {f[:-5] for f in os.listdir(os.path.join(cfg.checkout, 'scenarios')) if f.endswith('.yaml')}
    except OSError:
        raise BfError(CANNOT_CHECK, f'cannot read the public scenarios in {cfg.checkout}/scenarios')


def side_of(name):
    """windows, linux or None from a VM, scenario, round or job name."""
    if re.match(r'(bfl-|tplL-|ubuntu|debian|mint|freebsd|l\d+$)', name or ''):
        return 'linux'
    if re.match(r'(bf-|tpl2-|windows|winserver|w\d+$)', name or ''):
        return 'windows'
    return None


def template_key(cfg, scenario):
    """Which template a scenario clones, from its name; None when the name does not say."""
    if cfg.side == 'windows':
        return 'ws2022' if scenario.startswith('winserver') else 'win11' if scenario.startswith('windows') else None
    return next((k for k in cfg.pve.get('templates') or {} if scenario.startswith(k + '-') or (k == 'mint213' and scenario.startswith('mint21-'))), None)


def clone_gb(cfg, scenario, vms):
    """Disk a new VM of this scenario will declare: its template's, or the largest it could be."""
    key = template_key(cfg, scenario)
    t = vms.get((cfg.pve.get('templates') or {}).get(key))
    if t and t['gb']:
        return t['gb']
    sizes = SIDES[cfg.side].clone_gb
    return sizes.get(key) or (max(sizes.values()) if sizes else LINUX_CLONE_GB)
