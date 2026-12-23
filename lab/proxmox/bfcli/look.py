"""Commands that show something: status, scenarios, results, jobs, limits, versions, doctor. (scenarios can also add one.)"""
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

from . import actions, blind, jobs, lab
from .commands import Result, arg, command, ended, job_view, pwsh_env, step
from .core import BfError, CANNOT_CHECK, FAILED, NOT_FOUND, OK, USAGE, ago, credentials, epoch, read_json, refused, run, table, utc, write_atomic
from .rules import HANDS_OFF, NEVER_DELETE, REPLAY_ONLY, RULES, RUNNING_PER_SIDE, SIDES, TOTAL_DISK_GB, check_name, lower


@command('status', 'look', 'one screen: owner, slots, disk, VMs with the next command for each, jobs', arg('vm', nargs='?', metavar='VM', help='only this VM'))
def status(ctx, a):
    """One look at this side: who drives it, free slots and disk, every practice VM with its state and the next command, running jobs."""
    cfg = ctx.cfg
    rows, warn, code = lab.results(cfg), [], OK
    recs = [lab.need_record(cfg, a.vm)] if a.vm else lab.records(cfg)
    vms, pool, slots, disk = None, {}, None, None
    try:
        vms, pool = ctx.lab.vms, ctx.lab.pool
        used, other = ctx.lab.disk()
        hidden = [str(p['pid']) for p in ctx.lab.foreign if p['unknown']]
        if hidden:
            warn.append(f"cannot see what PowerShell process {', '.join(hidden)} does: bf starts no step beside it")
        slots = dict(running=ctx.lab.running(), starting=[n for n, _ in ctx.lab.coming()], max=lower(RUNNING_PER_SIDE, cfg.pve.get('runningLimit')))
        disk = dict(usedGb=round(used), shareGb=SIDES[cfg.side].disk_gb, otherPoolGb=other and round(other))
    except BfError as e:                                            # the files on this machine still say a lot
        code = e.code
        warn.append(e.message)
    h, out = ctx.owner.holder(), []
    for r in recs:
        live = pool.get(r['vmid'])
        v = dict(name=r['name'], vmid=r['vmid'], scenario=r['scenario'], seed=r['seed'], os=r['os'], state=lab.outcome(r, rows), phase=r['phase'], since=r['phaseAt'] or r['created'],
                 power=None if vms is None else live['status'] if live and live['name'] == r['name'] else 'gone', busy=ctx.lab.busy(r['name']))
        v['next'] = next_step(r, v)
        if v['busy'] and v['state'] == lab.NOT_STARTED:
            v['state'] = 'starting'
        out.append(v)
    known = {r['vmid'] for r in lab.records(cfg)}
    others = [dict(vmid=v['vmid'], name=v['name'], power=v['status']) for v in pool.values() if not v['template'] and v['vmid'] not in known]
    js, wd = [job_view(j) for j in ctx.store.active()], watchdog_view(cfg)
    data = dict(owner=h, slots=slots, disk=disk, vms=out, jobs=js, watchdog=wd, warnings=warn)
    if others and not a.vm:
        data['unrecorded'] = others
    t = [f"{cfg.side} side, held by {h['operator'] or 'nobody'}: {h['why']}"]
    if slots:
        t.append(f"slots: {len(slots['running'])} running + {len(slots['starting'])} starting of {slots['max']};  disk: {disk['usedGb']} of {disk['shareGb']} GB")
    t += [f'WARNING: {w}' for w in warn] + ([wd['text']] if wd else [])
    t += ['', table([[v['name'], v['vmid'], v['power'], v['state'], ago(epoch(v['since'])), v['next'], v['phase'] or v['busy'] or ''] for v in out],
                    ['VM', 'id', 'power', 'state', 'for', 'next', 'doing']) or 'no practice VM on record']
    if others and not a.vm:
        t += ['', 'in the pool without a record (bf does not touch them): ' + ', '.join(f"{v['name']} ({v['vmid']}, {v['power']})" for v in others)]
    if js:
        t += ['', table([[j['id'], j['kind'], j.get('vm') or '', j['operator'], ago(epoch(j.get('started')))] for j in js], ['job', 'kind', 'VM', 'by', 'running for'])]
    return Result(data, '\n'.join(t), code)


def next_step(r, v):
    n, ph = r['name'], r['phase']
    if r['vmid'] in HANDS_OFF:
        return '(off limits)'
    if v['busy']:
        return 'wait'
    if v['state'] in ('scored', 'void') and v['power'] == 'running' and r['vmid'] in NEVER_DELETE:
        return f'bf power off {n}'
    if r['vmid'] in NEVER_DELETE and v['state'] != 'in a round':
        return f'bf start {n} (replay)'
    if v['state'] == 'in a round':
        return f'bf score {n}' if lab.SETTLING.search(ph) or re.search('paste 2', ph, re.I) else f'bf report {n}'
    return {lab.NOT_STARTED: f'bf start {n}', 'unplayed': f'bf start {n}', 'building': f'bf resume {n}', 'scored': f'bf delete {n}', 'void': f'bf start {n}', 'failed': f'bf delete {n}'}.get(v['state'], '')


def watchdog_view(cfg):
    try:
        s = read_json(os.path.join(cfg.watchdog, 'status.json'))
    except (OSError, ValueError):
        return None
    if not isinstance(s, dict):
        return None
    d = dict(mode=s.get('mode'), beatAgeSec=int(time.time() - s['beat']) if isinstance(s.get('beat'), (int, float)) else None,
             paused=os.path.exists(os.path.join(cfg.watchdog, 'PAUSE')), hold=None, open=len(s['open']) if isinstance(s.get('open'), (list, dict)) else 0)
    try:
        h = read_json(os.path.join(cfg.watchdog, 'HOLD'))
        if h['until'] > time.time():
            d['hold'] = dict(until=utc(h['until']), why=h.get('why'))
    except (OSError, ValueError, KeyError, TypeError):
        pass
    old = d['beatAgeSec'] is None or d['beatAgeSec'] > 300
    d['text'] = f"watchdog: {'NO HEARTBEAT' if old else d['mode']}{', fixes paused' if d['paused'] else ''}{', slots on hold until ' + d['hold']['until'] if d['hold'] else ''}, {d['open']} open alert(s)"
    return d


# ---------------------------------------------------------------- scenarios
@command('scenarios', 'look', 'blind scenarios by name: list, validate, add, hold-out; show one after its score',
         arg('action', nargs='?', default='list', choices=['list', 'validate', 'show', 'add', 'hold-out']), arg('names', nargs='*', metavar='NAME'),
         arg('--unplayed', action='store_true', help='list: only those that were never scored and have no VM'), arg('--file', help='add: the yaml file (- reads it from standard input)'),
         arg('--name', help='add: the scenario name, if it is not the file name'),
         arg('--save', metavar='FILE', help='validate: keep the messages in a private file. They name what is planted, so the player must not read it'),
         changes=lambda a: a.action in ('add', 'hold-out'), sends='file')
def scenarios(ctx, a):
    """list                names, played or not. Never what is in them
validate NAME...    does the engine accept them, are the old installers there, does the plan work. Yes or no only
show NAME           the yaml, once it was scored here and no VM of it waits for its score
add --file F        put a new blind scenario in the blind tree, after validating it
hold-out NAME       before its first round: only its totals will ever be recorded and shown"""
    cfg = ctx.cfg
    if a.action == 'list':
        return list_scenarios(ctx, a)
    if a.action == 'add':
        return add_scenario(ctx, a)
    if not a.names:
        raise BfError(USAGE, f'which scenario? bf scenarios {a.action} NAME')
    for n in a.names:
        check_name(n, 'scenario')
        if n not in lab.scenario_names(cfg):
            raise BfError(NOT_FOUND, f'no scenario {n} in {cfg.scenarios}')
    rows = lab.results(cfg)
    if a.action == 'show':
        blind.need_scenario_open(cfg, a.names[0], rows)
        with open(os.path.join(cfg.scenarios, a.names[0] + '.yaml'), encoding='utf-8', errors='replace') as h:
            text = h.read()
        return Result(dict(name=a.names[0], text=text), text)
    if a.action == 'hold-out':
        n = a.names[0]

        def unplayed():
            if any(r.get('scenario') == n and lab.is_scored(r) for r in rows):
                raise refused('blind', f'{n} already has a score, so it cannot become held-out')
        return step(ctx, 'holdout', [('blind', unplayed)], actions.ps(cfg, actions.body(cfg, 'holdout', scenario=n)), scenario=n, env=actions.ps_env(cfg))
    keep = a.save and os.path.abspath(os.path.expanduser(a.save))
    if keep and os.path.exists(keep):
        raise BfError(USAGE, f'{keep} exists already', 'bf never writes over a file: give another name')
    log = []
    out = [validate(cfg, os.path.join(cfg.scenarios, n + '.yaml'), log) | dict(name=n) | ({'saved': keep} if keep else {}) for n in a.names]
    if keep:
        write_atomic(keep, '\n'.join(log))
    ok = all(x['ok'] for x in out)
    t = table([[x['name'], 'ok' if x['ok'] else 'NOT OK', 'yes' if x['valid'] else 'NO', x['installers'], 'works' if x['plan'] else 'FAILS'] for x in out], ['scenario', '', 'valid', 'installers', 'plan'])
    return Result(dict(scenarios=out), t + ('' if ok else '\nthe messages are withheld: they name what is planted. --save FILE keeps them for whoever wrote the scenario'), OK if ok else FAILED)


def list_scenarios(ctx, a):
    cfg = ctx.cfg
    rows, held, pub, recs, out = lab.results(cfg), blind.held_out_names(cfg), lab.public_names(cfg), lab.records(cfg), []
    for n in lab.scenario_names(cfg):
        mine = [r for r in rows if r.get('scenario') == n]
        out.append(dict(name=n, public=n in pub, rounds=sum(lab.is_scored(r) for r in mine), void=sum(bool(r.get('void')) for r in mine), heldOut=n in held,
                        vms=[v['name'] for v in recs if v['scenario'] == n]))
    if a.unplayed:
        out = [x for x in out if not x['rounds'] and not x['vms'] and not x['public']]
    t = table([[x['name'], 'public, not built' if x['public'] else 'held-out' if x['heldOut'] else 'played' if x['rounds'] else 'unplayed', x['rounds'], x['void'] or '', ', '.join(x['vms'])] for x in out],
              ['scenario', 'state', 'rounds', 'void', 'VMs now'])
    return Result(dict(scenarios=out), t or 'none')


def validate(cfg, yaml, log=None):
    """bluefire validate, validate --installers and plan. Their output names checks: it goes nowhere, or into a private file. log: a list that gets it."""
    log = [] if log is None else log

    def ask(*argv):
        rc, out, err = run([cfg.exe, *argv], timeout=120)
        log.append(f'$ bluefire {argv[0]} {os.path.basename(yaml)}\n{out}{err}')
        if rc in (124, 127):
            raise BfError(CANNOT_CHECK, f'cannot run {cfg.exe}', 'bf update engine --platform linux')
        return rc
    d = dict(valid=ask('validate', yaml) == 0, installers='not needed', plan=False)
    if d['valid']:
        if cfg.side == 'windows':
            d['installers'] = {0: 'all there', 3: 'MISSING'}.get(ask('validate', yaml, '--seed', '1', '--installers', os.path.join(cfg.blind, 'installers')), 'not checked')
        d['plan'] = ask('plan', yaml, '--seed', '1') == 0
    d['ok'] = d['valid'] and d['plan'] and d['installers'] != 'MISSING'
    return d


def add_scenario(ctx, a):
    cfg = ctx.cfg
    if not a.file:
        raise BfError(USAGE, 'bf scenarios add --file FILE')
    name = check_name(a.name or re.sub(r'\.yaml$', '', os.path.basename(a.file)), 'scenario')
    text = read_text(a.file)
    if name in lab.public_names(cfg):
        raise refused('public', f'{name} is a public scenario')
    if name in lab.scenario_names(cfg):
        raise BfError(USAGE, f'{name} is already there; a scenario is never overwritten', 'give the new one another name')
    if lab.side_of(name) != cfg.side:
        raise BfError(USAGE, f'{name}: the name must start with the platform, like {"windows11-" if cfg.side == "windows" else "debian12-"}...')
    ctx.owner.check(ctx.operator)
    tmp = os.path.join(cfg.state, 'tmp', name + '.yaml')
    write_atomic(tmp, text)
    try:
        v = validate(cfg, tmp)
    finally:
        os.unlink(tmp)
    if not v['ok']:
        raise BfError(FAILED, f"{name} was not added: valid {v['valid']}, installers {v['installers']}, plan {v['plan']}", 'whoever wrote it sees why with: bluefire validate')
    if not a.dry_run:
        write_atomic(os.path.join(cfg.scenarios, name + '.yaml'), text)
    return Result(dict(name=name, dryRun=a.dry_run, **v), f"{name} {'would be' if a.dry_run else 'is'} in the blind tree")


def read_text(f):
    """A text file somebody gave, or standard input for '-'."""
    try:
        if f == '-':
            return sys.stdin.read()
        with open(os.path.expanduser(f), encoding='utf-8-sig') as h:
            return h.read()
    except FileNotFoundError:
        raise BfError(NOT_FOUND, f'no file {f}') from None
    except (OSError, ValueError):
        raise BfError(USAGE, f'cannot read {f} as UTF-8 text') from None


# ---------------------------------------------------------------- results, jobs
@command('results', 'look', 'scores: the last rounds, newest last', arg('--last', type=int, default=20, metavar='N', help='how many (default 20; 0 = all)'),
         arg('--kind', choices=['first', 'replay', 'held-out', 'void']), arg('--scenario'), arg('--vm'), arg('--since', metavar='YYYY-MM-DD'))
def results(ctx, a):
    """The rows of results.ndjson without the misses: score, kind of round, time, toolkit, was the deep audit complete. Void rounds have no score."""
    rows, first, out = lab.results(ctx.cfg), set(), []
    for r in rows:
        d = {k: r.get(k) for k in lab.ROW_FIELDS if r.get(k) is not None} | dict(round=lab.base(r.get('dir')))
        scored = lab.is_scored(r)
        # Rows from before the field existed: the first score of a scenario is its first play.
        d['kind'] = 'void' if r.get('void') else r.get('roundKind') or ('held-out' if scored and blind.is_held_out(ctx.cfg, r) else '') or (('replay' if r.get('scenario') in first or 'replay' in str(r.get('note')).lower() else 'first') if scored else 'other')
        if scored:
            first.add(r.get('scenario'))
        if (not a.kind or d['kind'] == a.kind) and (not a.scenario or r.get('scenario') == a.scenario) and (not a.vm or r.get('name') == a.vm) and (not a.since or str(r.get('ts')) >= a.since):
            out.append(d)
    out = out[-a.last:] if a.last > 0 else out
    t = table([[str(d.get('ts'))[:16].replace('T', ' '), d.get('name'), '-' if d.get('max') is None else f"{d.get('score')}/{d.get('max')}", '' if d.get('pct') is None else f"{d['pct']}%",
                d['kind'], f"{int(d['roundSec'] / 60)} min" if d.get('roundSec') else '', {True: 'complete', False: 'INCOMPLETE'}.get(d.get('auditComplete'), ''),
                d.get('scriptsCommit') or '', d.get('voidReason') or d.get('note') or ''] for d in out], ['when', 'VM', 'score', '', 'kind', 'round', 'deep audit', 'toolkit', 'note'])
    return Result(dict(rows=out, total=len(rows)), t or 'no rounds')


@command('limits', 'look', 'slots and disk in use, and the limits')
def limits(ctx, a):
    """How many VMs run and how much disk is declared, against the limits. bf cannot raise a limit; the cluster enforces its own as well."""
    cfg, s = ctx.cfg, SIDES[ctx.cfg.side]
    used, other = ctx.lab.disk()
    r, c = ctx.lab.running(), ctx.lab.coming()
    d = dict(running=r, starting=[n for n, _ in c], runningMax=lower(RUNNING_PER_SIDE, cfg.pve.get('runningLimit')), diskGb=round(used), startingGb=round(sum(g for _, g in c)), diskShareGb=s.disk_gb,
             otherPoolGb=other and round(other), totalDiskGb=lower(TOTAL_DISK_GB, cfg.pve.get('diskLimitGB')))
    return Result(d, f"running: {len(r)} + {len(c)} starting of {d['runningMax']} ({', '.join(r) or 'none'})\ndisk: {d['diskGb']} GB + {d['startingGb']} GB starting, of {s.disk_gb} GB for {s.pool}\n"
                     f"both pools: {'the other one is not visible to this token' if other is None else str(round(used + other)) + ' GB'}, of {d['totalDiskGb']} GB\nbf cannot raise any of these")


@command('rules', 'look', 'the rules this tool enforces', anywhere=True)
def rules(ctx, a):
    return Result(dict(rules=[dict(name=n, rule=t) for n, t in RULES], neverDelete=NEVER_DELETE, replayOnly=REPLAY_ONLY, handsOff=HANDS_OFF), '\n'.join(f'{n:<10} {t}' for n, t in RULES))


@command('versions', 'look', 'commits of the scripts and the toolkit, and the engine binaries in use')
def versions(ctx, a):
    cfg, d = ctx.cfg, {}
    for k, p in (('bf', os.path.dirname(os.path.dirname(cfg.code_dir))), ('scripts', cfg.checkout), ('toolkit', cfg.toolkit)):
        d[k] = git_view(p)
    d['engine'] = []
    for p in ('windows', 'linux', 'freebsd'):
        for f in sorted(glob.glob(os.path.join(cfg.blind, 'dist', p, 'bluefire*'))):
            with open(f, 'rb') as h:
                d['engine'].append(dict(platform=p, file=os.path.basename(f), sha256=hashlib.sha256(h.read()).hexdigest()[:12], changed=utc(os.path.getmtime(f))))
    t = [f"{k:<8} {v['branch']} {v['commit']}{' +local changes' if v['dirty'] else ''}  {v['subject']}  ({v['path']})" if v else f'{k:<8} not found' for k, v in list(d.items())[:3]]
    return Result(d, '\n'.join(t + [f"engine   {e['platform']}/{e['file']}  {e['sha256']}  {e['changed']}" for e in d['engine']]))


def git_view(p):
    rc, out, _ = run(['git', '-C', p, 'log', '-1', '--format=%h%n%s'])
    if rc:
        return None
    c, s = (out.strip().split('\n') + [''])[:2]
    return dict(path=p, commit=c, subject=s, branch=run(['git', '-C', p, 'rev-parse', '--abbrev-ref', 'HEAD'])[1].strip(), dirty=bool(run(['git', '-C', p, 'status', '--porcelain', '-uno'])[1].strip()))


@command('doctor', 'look', 'is everything here that bf needs', anywhere=lambda cfg, a: cfg.side is None and not cfg.remotes)
def doctor(ctx, a):
    """Checks this controller: programs, settings, credentials (only whether they are there), Proxmox, scripts, engine, watchdog. Changes nothing."""
    cfg, out = ctx.cfg, []

    def check(name, fn, need=True):
        try:
            v = fn()
        except Exception as e:                                      # any surprise is a finding here, not a crash
            v = None
            out.append(dict(check=name, ok=False, needed=need, detail=getattr(e, 'message', None) or type(e).__name__))
            return
        out.append(dict(check=name, ok=bool(v), needed=need, detail='' if v is True else str(v or 'missing')))

    def scripts():
        with open(os.path.join(cfg.pve_dir, 'pve.ps1'), encoding='utf-8-sig') as h:
            return 'function Set-PveHeldOut' in h.read()
    check('settings', lambda: cfg.side and f"side {cfg.side}, {cfg.path if os.path.exists(cfg.path) else 'default settings'}")
    check('python', lambda: sys.version_info >= (3, 9) and sys.version.split()[0])
    for p, need in (('pwsh', True), ('git', True), ('bash', True), ('curl', True), ('tmux', False), ('xorriso', False), ('go', False)):
        check(p, lambda p=p: shutil.which(p), need)
    if cfg.side:
        check('pipeline scripts', lambda: os.path.exists(os.path.join(cfg.pve_dir, 'pve.ps1')) and (git_view(cfg.checkout) or {}).get('commit'))
        check('scripts know held-out', scripts, False)
        check('pve.json', lambda: cfg.pve.get('pool') == SIDES[cfg.side].pool and f"pool {cfg.pve['pool']}")
        check('student password file', lambda: os.path.exists(os.path.join(cfg.checkout, 'lab', 'practice-vms.json')))
        check('blind scenarios', lambda: len(lab.scenario_names(cfg)))
        check('bluefire program', lambda: os.access(cfg.exe, os.X_OK) and cfg.exe)
        check('Proxmox credentials', lambda: len(credentials()) == 3 and 'all three are set')
        check('Proxmox', lambda: f'{len(ctx.lab.pool)} VMs in {SIDES[cfg.side].pool}')
        check('watchdog', lambda: (watchdog_view(cfg) or {}).get('text'), False)
        check('state folder', lambda: (os.makedirs(cfg.state, mode=0o700, exist_ok=True) or os.access(cfg.state, os.W_OK)) and cfg.state)
    ok = all(c['ok'] for c in out if c['needed'])
    return Result(dict(checks=out), table([['ok' if c['ok'] else 'MISSING' if c['needed'] else 'no', c['check'], c['detail']] for c in out], ['', 'check', '']), OK if ok else FAILED)


def entry(line):
    """A line of history.ndjson, or None when it is cut or not one."""
    try:
        x = json.loads(line)
        return x if isinstance(x, dict) and {'at', 'operator', 'code', 'command'} <= set(x) else None
    except ValueError:
        return None


@command('history', 'look', 'who changed what with bf', arg('--last', type=int, default=30))
def history(ctx, a):
    try:
        with open(os.path.join(ctx.cfg.state, 'history.ndjson'), encoding='utf-8') as h:
            out = [x for x in map(entry, h) if x][-a.last:]
    except FileNotFoundError:
        out = []
    return Result(dict(history=out), table([[x['at'], x['operator'], x['code'], 'bf ' + x['command']] for x in out], ['when', 'who', 'exit', 'command']) or 'nothing yet')


@command('watch', 'look', 'the live screen (watch.ps1), at a terminal')
def watch(ctx, a):
    if a.json or not sys.stdout.isatty():
        raise BfError(USAGE, 'watch draws a live screen and needs a terminal', 'use bf status --json')
    return Result(code=subprocess.call(['pwsh', '-NoProfile', '-File', os.path.join(ctx.cfg.pve_dir, 'watch.ps1')], env=pwsh_env(ctx.cfg)))


# ================================================================ jobs
JOB = arg('job', nargs='?', default='last', metavar='JOB|VM', help='default: the newest job')


def of_this_machine(cfg, a):
    """Jobs named x1, x2 ... belong to a machine that is no controller: its own tests. They are not on the other side of ssh."""
    return cfg.side is None and bool(re.fullmatch(r'x\d+', a.job or ''))


@command('jobs', 'jobs', 'running and finished jobs', arg('--all', action='store_true', help='all, not only the last 15'))
def list_jobs(ctx, a):
    js = [job_view(j) for j in ctx.store.all()]
    js = js if a.all else js[-15:]
    return Result(dict(jobs=js), table([[j['id'], j['kind'], j.get('vm') or j.get('scenario') or j.get('about') or '', j['state'], j['operator'], ago(epoch(j.get('started'))), j.get('why') or ''] for j in js],
                                       ['job', 'kind', 'VM', 'state', 'by', 'started', 'why']) or 'no jobs')


@command('wait', 'jobs', 'wait for a job; its exit code is the answer', JOB, arg('--minutes', type=float, help='give up after this long (exit 7; the job goes on)'), anywhere=of_this_machine)
def wait(ctx, a):
    """Safe to interrupt and to repeat: the job does not depend on it."""
    return ended(*jobs.follow(ctx.store, ctx.store.find(a.job)['id'], timeout_min=a.minutes))


@command('logs', 'jobs', "a job's output", JOB, arg('-f', '--follow', action='store_true', help='keep showing it until the job ends'), arg('--lines', type=int, default=60),
         arg('--raw', action='store_true', help='the lines withheld from a blind build, once that VM is scored'), anywhere=of_this_machine)
def logs(ctx, a):
    """A build's log leaves out every line that could name what was planted; the other steps are shown as they are."""
    cfg, j = ctx.cfg, ctx.store.find(a.job)
    path = ctx.store.path(j['id'], 'log')
    if a.raw:
        rec = lab.record(cfg, j['vm']) if j.get('vm') else None
        if j.get('blind') and not (rec and blind.vm_scored(cfg, rec, lab.results(cfg))):
            raise refused('blind', f"the withheld lines of job {j['id']} are not shown before {j.get('vm')} is scored", 'bf build-log VM --save FILE keeps the log for somebody who does not play it')
        path = ctx.store.path(j['id'], 'private')
    if a.follow and not a.raw and not a.json:
        j, _ = jobs.follow(ctx.store, j['id'], out=lambda x: print(x, flush=True))
        return Result(code=ended(j).code)
    try:
        with open(path, encoding='utf-8', errors='replace') as h:
            lines = h.read().splitlines()
    except FileNotFoundError:
        lines = []
    lines = lines[-a.lines:] if a.lines > 0 else lines
    return Result(dict(job=job_view(j), lines=lines), '\n'.join(lines))


@command('cancel', 'jobs', 'stop a job (the VM stays as it is)', arg('job', metavar='JOB'), changes=True, anywhere=of_this_machine, confirm=lambda a: f'Stop job {a.job}; its VM stays as it is.')
def cancel(ctx, a):
    j = ctx.store.find(a.job)
    if j['operator'] != ctx.operator and ctx.cfg.side:
        ctx.owner.check(ctx.operator)
    if j['state'] in jobs.DONE:
        return Result(dict(job=job_view(j)), f"job {j['id']} has ended already: {j['state']}")
    if not a.dry_run:
        ctx.confirm(f'Stop job {a.job}; its VM stays as it is.')
        j = ctx.store.cancel(j)
    return Result(dict(job=job_view(j)), f"job {j['id']}: {'would be stopped' if a.dry_run else j['state']}")
