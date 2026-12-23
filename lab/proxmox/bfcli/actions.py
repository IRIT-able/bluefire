"""The steps that change something. Each one is the pipeline's own function, called the way the runbook calls it; bf adds the checks
before it and the record after it.

PowerShell text here takes only names that passed check_name; free text and paths go through environment variables.
"""
import json
import os
import random
import re

from . import lab
from .core import BfError, CANNOT_CHECK, FAILED, LOCKED, NOT_FOUND, OK, USAGE, VOID, append_line, epoch, refused, utc, write_atomic
from .rules import SIDES, check_disk, check_name, check_slot, check_untouched

# When a step is stopped if it has not ended by itself; the functions have their own, shorter limits.
MINUTES = dict(build=120, resume=120, start=240, run=240, score=90, delete=15, snapshot=35, rollback=40, power=20, void=5, overlay=20, reaudit=60,
               guest=30, holdout=2, template=60, finish=150, key=20, test=360)
LOOK = "$null = 'bf-look'; "             # marks a short read-only question, so that nobody takes it for a running step
TOOLKIT_REPO = 'https://github.com/IRIT-able/cp-linux-hardening/archive/refs/heads'


class Lab:
    """One look at the side: VMs in Proxmox, records, results, running steps. Asked once per command."""
    def __init__(self, cfg, store):
        self.cfg, self.store, self.side = cfg, store, SIDES[cfg.side]
        self.pve = lab.Proxmox(cfg)
        pool = cfg.pve.get('pool')
        if pool and pool != self.side.pool:
            raise BfError(CANNOT_CHECK, f"pve.json says pool '{pool}', but this is the {cfg.side} side ({self.side.pool})", rule='pools')
        self._vms = self._foreign = None

    @property
    def vms(self):
        if self._vms is None:
            self._vms = self.pve.vms()
        return self._vms

    @property
    def pool(self):
        return {i: v for i, v in self.vms.items() if v['pool'] == self.side.pool}

    @property
    def records(self):
        return lab.records(self.cfg)

    @property
    def foreign(self):
        if self._foreign is None:
            from .jobs import foreign_steps
            names = set(lab.scenario_names(self.cfg)) | {v['scenario'] for v in self.records if v.get('scenario')}
            self._foreign = foreign_steps(self.store, [v['name'] for v in self.records], sorted(names))
        return self._foreign

    def busy(self, name):
        """What is working on this VM: a bf job, or a step somebody started without bf."""
        for j in self.store.active():
            if j.get('vm') == name:
                return f"job {j['id']} ({j['kind']}, by {j['operator']}) is working on it"
        rec = next((v for v in self.records if v['name'] == name), {})
        for p in self.foreign:                                      # a build is started with the scenario's name; its VM's name comes later
            if name in p['vms'] or (rec.get('status') == 'building' and rec['scenario'] in p['scenarios']):
                return f"process {p['pid']} (a pipeline step started without bf) is working on it"
        return None

    def check_all_visible(self):
        """Raises while a PowerShell runs here that nobody can look into: it could be a step on any VM."""
        p = next((p for p in self.foreign if p['unknown']), None)
        if p:
            raise BfError(CANNOT_CHECK, f"process {p['pid']} is a PowerShell whose work cannot be read, so it may be a step on this side", 'let it end or close it, then try again', 'one-step')

    def running(self):
        return sorted(v['name'] or f"VM {v['vmid']}" for v in self.pool.values() if v['status'] != 'stopped' and not v['template'])

    def coming(self):
        """Steps that will take a slot, and disk, but are not up yet: -> [(name, GB still to be declared)]."""
        run_, there, out = set(self.running()), {v['name'] for v in self.pool.values()}, []
        for j in self.store.active():
            n = j.get('vm') or j.get('template')
            if j['kind'] in ('build', 'resume', 'start', 'power', 'template', 'finish') and j.get('takesSlot', True) and n not in run_:
                out.append((n or j.get('scenario') or j['id'], j.get('needGb') or 0 if n not in there else 0))
        for p in self.foreign:
            if p['template'] and template_vm(self.cfg, p['template']) not in run_:
                n = template_vm(self.cfg, p['template'])
                out.append((n, 0 if n in there else template_gb(self.cfg, p['template'])))
            for v in self.records:
                if v['name'] in p['vms'] and v['name'] not in run_:
                    out.append((v['name'], 0))
            for s in p['scenarios']:
                if not any(v['scenario'] == s and (epoch(v['created']) or 0) >= p['start'] - 60 for v in self.records) and not p['vms']:
                    out.append((s, lab.clone_gb(self.cfg, s, self.vms)))
        return out

    def disk(self):
        """-> (this pool GB, other pool GB or None when this token does not see it)."""
        other = [v['gb'] for v in self.vms.values() if v['pool'] in {s.pool for s in SIDES.values()} - {self.side.pool}]
        return sum(v['gb'] for v in self.pool.values()), sum(other) if other else None

    # ---- checks used by several commands
    def check_idle(self, name):
        b = self.busy(name)
        if b:
            raise BfError(LOCKED, f'{name}: {b}', 'bf wait or bf logs follows a job', 'one-step')
        self.check_all_visible()

    def check_match(self, rec):
        """The VM in Proxmox is the one in the record; for everything that changes a VM."""
        check_untouched(rec['vmid'])
        live = self.pve.live(rec['vmid'])
        if live is None:
            raise BfError(NOT_FOUND, f"{rec['name']} (VM {rec['vmid']}) no longer exists in Proxmox", 'bf delete removes the left-over record')
        if live['name'] != rec['name'] or live['pool'] != self.side.pool or live['template']:
            raise refused('pools', f"VM {rec['vmid']} is '{live['name']}' in pool '{live['pool']}'{', a template' if live['template'] else ''}, not {rec['name']}: numbers get reused")
        return live

    def check_slot(self, name=None):
        if name in self.running():
            return                                                  # it has its slot already
        self.check_all_visible()
        check_slot(self.running(), [n for n, _ in self.coming()], self.cfg.pve.get('runningLimit'))

    def check_disk(self, need):
        used, other = self.disk()
        check_disk(self.cfg.side, used, need, sum(g for _, g in self.coming()), other, self.cfg.pve.get('diskLimitGB'))


def template_vm(cfg, os_):
    """The name New-PveTemplate / New-PveLinuxTemplate gives the VM it installs."""
    return ('tpl2-' if cfg.side == 'windows' else 'tplL-') + os_


def template_gb(cfg, os_):
    return SIDES[cfg.side].clone_gb.get(os_, 40 if cfg.side == 'windows' else 25)


# ---------------------------------------------------------------- the PowerShell of each step
def q(name):
    return "'" + check_name(name) + "'"


def ps(cfg, body):
    """The command line of a step: pwsh -Command '. ./lab/proxmox/pve.ps1; ...', the form the runbook and the watchdog know."""
    # A branch somebody asked for is played, also on FreeBSD, where pve.json's cpBranchBsd would win over the variable.
    own = "if ($env:BF_TOOLKITBRANCH) { function Get-PveCpBranch([switch]$Bsd) { $env:BF_TOOLKITBRANCH } }; " if cfg.side == 'linux' else ''
    load = f"$PSStyle.OutputRendering = 'PlainText'; . ./lab/proxmox/{SIDES[cfg.side].script}; $RepoDir = $env:BF_BLIND; $BfExe = $env:BF_EXE; " + own
    return ['pwsh', '-NoProfile', '-NonInteractive', '-Command', load + body]


def ps_env(cfg, extra=None, toolkit=None):
    env = dict(BF_BLIND=cfg.blind, BF_EXE=cfg.exe)
    if toolkit:
        env.update({'BFL_CPBRANCH': toolkit, 'BF_TOOLKITBRANCH': toolkit} if cfg.side == 'linux' else {'BF_CPZIP': f'{TOOLKIT_REPO}/{toolkit}.zip'})
    return {**env, **(extra or {})}


OURS = "if (-not (Test-PveVmOurs {id} {n})) {{ throw 'VM {id} no longer exists' }}; "


def body(cfg, kind, name=None, vmid=None, **a):
    """The PowerShell for one step. win / lin: the two sides' own functions."""
    win, n = cfg.side == 'windows', q(name) if name else ''
    ours = OURS.format(id=int(vmid), n=n) if vmid else ''
    lin = '' if win else 'Linux'
    if kind == 'build':
        return f"New-Pve{lin}PracticeVm {q(a['scenario'])} -Seed {int(a['seed'])} -Name {n}"
    if kind == 'resume':
        return f'Resume-Pve{lin}PracticeVms {n}'
    if kind == 'start':
        return f'Start-Pve{lin}Round {n}'
    if kind == 'run':
        # A config that does not parse must fail here, not inside the round. Newer scripts check the scoring program themselves.
        parse = '$null = Import-PowerShellDataFile $env:BF_CONF; ' if win else "bash -n $env:BF_CONF; if ($LASTEXITCODE) { throw 'the config is not valid shell syntax' }; "
        probe = (f"if (-not (Get-Command Assert-PveEngine -ErrorAction Ignore)) {{ $up = $false; foreach ($i in 1..3) {{ if ($up) {{ break }}; "
                 f"$up = [bool]$(try {{ Get-Pve{lin}Report {int(vmid)} }} catch {{ if ($i -lt 3) {{ Start-Sleep 15 }} }}) }}; "
                 "if (-not $up) { throw 'the scoring program does not answer: paste 2 was not run (bf engine, bf void)' } }; ")
        return parse + ours + probe + f'Invoke-Pve{lin}Run {n} $env:BF_CONF -Note $env:BF_NOTE'
    if kind == 'score':
        return ours + f'Complete-Pve{lin}Run {n} -Note $env:BF_NOTE'
    if kind == 'engine':
        state = f"$(if (Get-Command Get-Pve{lin}EngineState -ErrorAction Ignore) {{ Get-Pve{lin}EngineState {int(vmid)} }})"
        return (ours + f"$up = [bool]$(try {{ Get-Pve{lin}Report {int(vmid)} }} catch {{ }}); $s = {state}; "
                "'BF-JSON ' + (@{ answers = $up; service = $s.service; file = $s.file } | ConvertTo-Json -Compress)")
    if kind == 'delete':
        if a.get('gone'):
            return f"if (Test-PveVmOurs {int(vmid)} {n}) {{ throw 'VM {int(vmid)} exists again: nothing deleted' }}; Remove-PveVm {n}"
        # Name, number, pool and template flag once more, in the same process and right before the delete.
        return (f"$v = Get-PveVm {n}; if ([int]$v.vmid -ne {int(vmid)}) {{ throw 'the record changed: nothing deleted' }}; "
                f"$c = Invoke-Pve GET \"$(Get-PveNodePath)/qemu/{int(vmid)}/config\"; "
                f"if ($c.name -cne {n} -or $c.template) {{ throw 'VM {int(vmid)} is not {name}, or it is a template: nothing deleted' }}; {ours}"
                f"Remove-PveVm {n}; "
                f"if (Invoke-Pve GET '/cluster/resources?type=vm' | Where-Object {{ $_.vmid -eq {int(vmid)} -and $_.name -ceq {n} -and $_.status -eq 'running' }}) {{ Write-Warning 'Proxmox still lists it as running' }}")
    if kind == 'snapshot':
        return ours + (f"Wait-PveTask (Invoke-Pve POST \"$(Get-PveNodePath)/qemu/{int(vmid)}/snapshot\" @{{ snapname = {q(a['snapshot'])}; description = $env:BF_NOTE }}) 30; "
                       f"'snapshot {a['snapshot']} made'")
    if kind == 'rollback':
        return ours + (f"Stop-PveVm {int(vmid)} -Hard; Wait-PveTask (Invoke-Pve POST \"$(Get-PveNodePath)/qemu/{int(vmid)}/snapshot/{check_name(a['snapshot'])}/rollback\"); "
                       f"'{name} is back at {a['snapshot']}, switched off'")
    if kind == 'power':
        if a['on']:
            return ours + (f"if ((Get-PveStatus {int(vmid)}) -ne 'running') {{ Wait-PveTask (Invoke-Pve POST \"$(Get-PveNodePath)/qemu/{int(vmid)}/status/start\") }}; "
                           f"\"{name} is $(Get-PveStatus {int(vmid)})\"")
        return ours + f"Stop-PveVm {int(vmid)}{' -Hard' if a.get('hard') else ''}; \"{name} is $(Get-PveStatus {int(vmid)})\""
    if kind == 'void':
        # The same row and record as Stop-PveVoidRound writes when the scoring program is lost, with the operator's reason.
        return (f"$v = Get-PveVm {n}; $row = [ordered]@{{ ts = (Get-Date).ToString('o'); name = {n}; scenario = $v.scenario; seed = $v.seed; os = $v.os; void = $true; "
                "voidReason = $env:BF_NOTE; voidAt = 'by hand'; score = $null; points = $null; penalties = $null; max = $null; pct = $null; misses = @(); runSec = 0; "
                "engine = $null; note = 'ended with bf void'; dir = $env:BF_DIR }; $row | ConvertTo-Json -Compress -Depth 4 | Add-Content $Results; "
                "$v.status = 'played'; $v.phase = 'VOID round, no score: ended by hand (reason in results.ndjson)'; $v.phaseAt = (Get-Date).ToString('o'); Save-PveVm $v; "
                f"'{name} : VOID round, not a score'")
    if kind == 'overlay':
        files = ', '.join("'" + f + "'" for f in a['files'])
        return f"& ./lab/proxmox/tools/overlay.ps1 -Name {n} -Files @({files}) -Repo $env:BF_TOOLKIT"
    if kind == 'reaudit':
        return ours + reaudit(cfg, name, int(vmid), a['what'])
    if kind == 'buildlog':
        if a.get('save'):
            get = f"Invoke-PveGuest {int(vmid)} 'Get-Content C:\\Windows\\Temp\\bf-build.log -Raw; exit 0' 60" if win else f"Invoke-PveGuestSh {int(vmid)} 'cat /var/log/bf-build.log' 60"
            return f"{ours}Set-Content -LiteralPath $env:BF_OUT ({get}); 'BF-JSON {{}}'"
        # Only yes/no answers, counts and the name of the section: never a line of the log.
        probe = f'Invoke-PveGuest {int(vmid)} $BuildProbe 60' if win else f"Invoke-PveGuestSh {int(vmid)} $(if ((Get-PveVm {n}).bsd) {{ $BuildProbeB }} else {{ $BuildProbeL }}) 60"
        return (f"{ours}$p = {probe} | ConvertFrom-Json; $sec = if (\"$($p.last)\" -match '^== (accounts|README|scoring engine|cleanup)') {{ $Matches[1] }}; "
                "'BF-JSON ' + (@{ running = [bool]($p.running -or $p.building); failed = [bool]$p.failed; finished = -not $p.launch; section = $sec; readme = [bool]$p.readme; "
                "forensicsQuestions = [int]$p.fq } | ConvertTo-Json -Compress)")
    if kind == 'guest':
        return ours + (f'Invoke-PveGuest{"" if win else "Sh"} {int(vmid)} (Get-Content -LiteralPath $env:BF_SCRIPT -Raw) {int(a["seconds"])}')
    if kind == 'key':
        return ours + f'Save-Pve{lin}AnswerKey {n}'
    if kind == 'holdout':
        return f"if (-not (Get-Command Set-PveHeldOut -ErrorAction Ignore)) {{ throw 'these pipeline scripts are too old for held-out scenarios: bf update scripts' }}; Set-PveHeldOut {q(a['scenario'])}"
    if kind == 'template':
        return f"New-Pve{lin}Template {q(a['os'])}"
    if kind == 'finish':
        return f"Complete-Pve{lin}Template {q(a['os'])}"
    raise KeyError(kind)


def reaudit(cfg, name, vmid, what):
    """The deep audit (or the forensics report) once more, as the student, into the round folder: for a fix copied in with bf overlay."""
    if cfg.side == 'windows':
        script, out = ('Forensics-Report', 'forensics-rerun') if what == 'forensics' else ('Full-Audit', 'audit-rerun')
        return (f"$t = \"re$(Get-Random -Maximum 99999)\"; Start-PveStudentJob {vmid} $t \"cd `$HOME\\Desktop\\$CpDir; powershell -ExecutionPolicy Bypass -File .\\{script}.ps1\"; "
                f"$null = Wait-PveStudentJob {vmid} $t 45; $x = Invoke-PveGuest {vmid} 'Get-Content (Get-ChildItem C:\\Users\\*\\Desktop\\{script}-*.txt | Sort-Object LastWriteTime | "
                "Select-Object -Last 1).FullName -Raw -Encoding utf8; Get-Process notepad -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; exit 0' 180; "
                f"Set-Content \"$((Get-PveVm '{name}').round)/{out}.txt\" $x; 'saved {out}.txt in the round folder'")
    return (f"$b = Test-PveIdBsd {vmid}; $t = \"re$(Get-Random -Maximum 99999)\"; "
            f"Start-PveLinuxStudentJob {vmid} $t $(if ($b) {{ 'cd ~/cp-linux/freebsd && sudo -A ./full-audit.sh --no-net' }} else {{ 'cd ~/cp-linux && sudo -A ./recon.sh --deep' }}); "
            f"$null = Wait-PveLinuxStudentJob {vmid} $t 45; $g = if ($b) {{ 'cp-full-audit' }} else {{ 'cp-recon' }}; "
            f"$x = Invoke-PveGuestSh {vmid} \"cat `$(ls -t /root/$g-*.txt | head -n1)\" 120; Set-Content \"$((Get-PveVm '{name}').round)/audit-rerun.txt\" $x; 'saved audit-rerun.txt in the round folder'")


# ---------------------------------------------------------------- names and seeds
def vm_name(cfg, scenario, seed):
    """The name New-PvePracticeVm / New-PveLinuxPracticeVm would choose; passed on explicitly, so both always agree."""
    s = re.sub(r'-(hard|medium|easy)$', '', scenario)
    return f"bf-{re.sub(r'^(windows[0-9]+|winserver[0-9]+)-', '', s)}-s{seed}" if cfg.side == 'windows' else f'bfl-{s}-s{seed}'


def new_seed():
    return random.randint(1, 99999)


def check_scenario(cfg, scenario):
    check_name(scenario, 'scenario')
    if scenario in lab.public_names(cfg) and cfg.pve.get('allowPublicScenarios') is not True:
        raise refused('public', f'{scenario} is a public scenario: only blind scenarios are built and played', 'bf scenarios lists the blind ones')
    if scenario not in lab.scenario_names(cfg):
        raise BfError(NOT_FOUND, f'no scenario {scenario} in {cfg.scenarios}', 'bf scenarios lists them')


# ---------------------------------------------------------------- how a step ended
def finish(cfg, j, code):
    """After a step: what the records and results say, which decides more than the exit code. -> (state, exit, result, why)"""
    kind, name = j['kind'], j.get('vm')
    text = ''
    try:
        with open(os.path.join(cfg.state, 'jobs', j['id'], 'log'), encoding='utf-8') as f:
            text = f.read()
    except OSError:
        pass
    m = re.findall(r'(?m)^BF-JSON (\{.*\})$', text)
    res = json.loads(m[-1]) if m else {}
    if kind in ('build', 'resume'):
        r = lab.record(cfg, name)
        if r and r['status'] == 'ready':
            return 'done', OK, dict(vm=name, vmid=r['vmid'], minutes=r['buildMinutes']), ''
        if not r:
            return 'failed', FAILED, res, 'no VM was made (see the log)'
        why = {'failed': 'the build failed inside the VM', 'timeout': 'the build did not finish in time', 'building': 'the build was interrupted: bf resume picks it up'}.get(r['status'], f"the VM is {r['status']}")
        return 'failed', FAILED, dict(vm=name, vmid=r['vmid'], status=r['status']), why
    if kind == 'start':
        r = lab.record(cfg, name)
        if code == 0 and r and r['status'] == 'playing':
            d = r['round']
            return 'done', OK, dict(round=lab.base(d), folder=d, audit=audit_line(d), **({'timeUp': True} if 'ran out' in r['phase'] else {})), ''
        return 'failed', FAILED, res, 'the round did not start (see the log): bf start tries again, bf void gives up. There is nothing to score'
    if kind in ('run', 'score'):
        t0 = (epoch(j['started']) or 0) - 2
        new = [r for r in lab.results(cfg) if r.get('name') == name and (epoch(r.get('ts')) or 0) >= t0]
        if not new:
            return 'failed', FAILED, res, 'no score was recorded (see the log); bf score collects it again'
        row = {k: new[-1].get(k) for k in lab.ROW_FIELDS if new[-1].get(k) is not None} | dict(round=lab.base(new[-1].get('dir')))
        write_round_log(cfg, j, new[-1])
        return ('void', VOID, row, new[-1].get('voidReason') or 'void') if new[-1].get('void') else ('done', OK, row, '')
    if kind == 'void':
        new = [r for r in lab.rows_of(lab.results(cfg), lab.need_record(cfg, name)) if r.get('void')]
        if code or not new:
            return 'failed', FAILED, res, 'no void row was written (see the log)'
        write_round_log(cfg, j, new[-1])
        return 'done', OK, dict(vm=name, void=True, voidReason=new[-1].get('voidReason')), ''
    if kind == 'delete':
        gone = not os.path.exists(os.path.join(cfg.pve_dir, 'vms', f'{name}.json'))
        return ('done', OK, dict(vm=name, vmid=j['vmid']), '') if code == 0 and gone else ('failed', FAILED, res, 'the VM or its record is still there (see the log)')
    if code == 0:
        return 'done', OK, res, ''
    return 'failed', FAILED, res, f'exit code {code} (see the log)'


def audit_line(folder):
    try:
        with open(os.path.join(folder, 'audit-check.json'), encoding='utf-8-sig') as f:
            c = json.load(f)
        return {k: c.get(k) for k in ('complete', 'run', 'expected', 'p1', 'p2', 'p3', 'why') if c.get(k) is not None}
    except (OSError, ValueError, TypeError, AttributeError):
        return None


def write_round_log(cfg, j, row):
    """One line at the end of the round log the agents keep, so that a round played by hand is in it too. After the score only."""
    if row.get('void'):
        what = f"VOID: {row.get('voidReason')}"
    else:
        cov = row.get('auditCoverage') or {}
        n = {k: sum(int(c.get(k) or 0) for c in (cov.get('missed') or {}).values() if isinstance(c, dict)) for k in ('flagged', 'shown', 'notShown')}
        what = (f"{row.get('score')}/{row.get('max')} ({row.get('pct')}%), {row.get('roundKind') or 'kind not recorded'}, {int((row.get('roundSec') or 0) / 60)} min, "
                f"toolkit {row.get('scriptsCommit') or '?'}" + (f", AUDIT COVERAGE: flagged {n['flagged']} / shown {n['shown']} / not shown {n['notShown']}" if cov else ''))
    note(cfg, j['operator'], f"{row.get('name')} (VM {j.get('vmid')}), {row.get('scenario')} seed {row.get('seed')}: {what}")


def note(cfg, operator, text):
    append_line(cfg.round_log, f"- {utc()} [{operator}, bf] {' '.join(text.split())}", 0o664)


def check_branch(name):
    if not re.fullmatch(r'[A-Za-z0-9][\w./-]{0,99}', name) or '..' in name:
        raise BfError(USAGE, f'toolkit branch {name!r} is not a branch name')
    return name


def usual_toolkit(cfg, vm):
    """The branch from bf.json, or None: the pipeline scripts choose. They have their own setting for FreeBSD."""
    if not cfg.toolkit_branch or (cfg.pve.get('cpBranchBsd') and str((lab.record(cfg, vm) or {}).get('os')).startswith('freebsd')):
        return None
    return check_branch(cfg.toolkit_branch)


def keep_toolkit(cfg, vm, branch):
    f = os.path.join(cfg.state, 'toolkit', check_name(vm))
    if branch:
        write_atomic(f, branch + '\n')
    elif os.path.exists(f):
        os.unlink(f)


def toolkit_of(cfg, vm):
    """The toolkit branch of this VM's round: paste 2 must use the one paste 1 used."""
    try:
        with open(os.path.join(cfg.state, 'toolkit', check_name(vm)), encoding='utf-8') as h:
            kept = h.read().strip()
    except OSError:
        return usual_toolkit(cfg, vm)
    return check_branch(kept) if kept else None
