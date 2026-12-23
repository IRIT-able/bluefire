"""Commands that play a round, look at it after its score, and handle its VM."""
import json
import os
import re
import shlex
import sys
import time

from . import actions, blind, lab
from .commands import NOTE, Result, VM, WAIT, arg, command, ended, look_inside, question, step, vm_step
from .core import BfError, CANNOT_CHECK, FAILED, NOT_FOUND, OK, USAGE, epoch, read_json, refused, run, table, utc, write_atomic
from .look import read_text
from .rules import HANDS_OFF, NEVER_DELETE, REPLAY_ONLY, SIDES, check_delete, check_name, check_replay_snapshot


# ================================================================ play a round
@command('build', 'round', '1. build a practice VM from a blind scenario', arg('scenario', nargs='+', metavar='SCENARIO'), arg('--seed', type=int, help='1 to 99999; default: a new one'), WAIT, changes=True)
def build(ctx, a):
    """Clones the template, plants the scenario, checks the build and snapshots it as 'practice'. One job per scenario. Windows 10-30 min, Linux a few.
Refused: public scenarios, a fourth running VM, more disk than this side's share."""
    if a.seed is not None and (len(a.scenario) > 1 or not 1 <= a.seed <= 99999):
        raise BfError(USAGE, '--seed is 1 to 99999 and for one scenario')
    if len(a.scenario) == 1:
        return build_one(ctx, a.scenario[0], a.seed, a.wait)
    out = []
    for s in a.scenario:
        try:
            out.append(build_one(ctx, s, None, False))
        except BfError as e:
            out.append(Result(dict(scenario=s, error=e.as_dict()), f'{s} was not started: {e.message}', e.code))
    if a.wait:
        from . import jobs
        out = [ended(*jobs.follow(ctx.store, r.data['job']['id'])) if r.data.get('job') else r for r in out]
    code = next((r.code for r in out if r.code), OK)
    # Codes 2 to 6 say that nothing was changed: that is not so when one of them did start.
    return Result(dict(builds=[r.data for r in out]), '\n'.join(r.text for r in out), FAILED if code and any(r.data.get('job') for r in out) else code)


def build_one(ctx, scenario, seed, wait):
    cfg = ctx.cfg
    ctx.look_again()
    actions.check_scenario(cfg, scenario)
    seed = seed or actions.new_seed()
    name = actions.vm_name(cfg, scenario, seed)
    gb = lab.clone_gb(cfg, scenario, ctx.lab.vms)

    def fresh():
        if lab.record(cfg, name) or name in [v['name'] for v in ctx.lab.vms.values()]:
            raise BfError(USAGE, f'{name} already exists', 'choose another --seed')
    checks = [('public', lambda: actions.check_scenario(cfg, scenario)), ('one-step', fresh), ('slots', ctx.lab_check('check_slot')), ('disk', ctx.lab_check('check_disk', gb))]
    return step(ctx, 'build', checks, actions.ps(cfg, actions.body(cfg, 'build', name, scenario=scenario, seed=seed)), vm=name, scenario=scenario, seed=seed, needGb=gb, env=actions.ps_env(cfg), wait=wait, blind=True)


@command('resume', 'round', '   pick up a build whose job was lost', VM, WAIT, changes=True)
def resume(ctx, a):
    """Goes on watching a build that still runs in the VM (or has finished there) after its job was killed, and takes the 'practice' snapshot."""
    def state():
        st = lab.need_record(ctx.cfg, a.vm)['status']
        if st not in ('building', 'timeout'):
            raise BfError(USAGE, f'{a.vm} is {st}, not an interrupted build')
    return vm_step(ctx, 'resume', a.vm, [('one-step', state), ('slots', ctx.lab_check('check_slot', a.vm))], wait=a.wait, blind=True)


@command('build-log', 'round', "   how far a build is; keep a failed build's log for diagnosis", VM,
         arg('--save', metavar='FILE', help='save the whole log to a private file, without showing it. Whoever reads it is no longer blind'))
def build_log(ctx, a):
    """Yes/no answers about a build: running, failed, finished, and the section it is in. The log itself names what was planted, so it is
not printed before the round is scored. --save FILE keeps it for somebody who does not play this scenario."""
    if not a.save:
        d = look_inside(ctx, 'buildlog', a.vm)
        return Result(dict(vm=a.vm, **d), '\n'.join(f'{k}: {v}' for k, v in d.items()))
    f = os.path.abspath(os.path.expanduser(a.save))
    if os.path.exists(f):
        raise BfError(USAGE, f'{f} exists already')
    write_atomic(f, '')                                             # made with mode 600 before anything is in it
    try:
        look_inside(ctx, 'buildlog', a.vm, env={'BF_OUT': f}, save=True)
    except BaseException:
        os.unlink(f)                                                # an empty file would stop the next try
        raise
    return Result(dict(vm=a.vm, saved=f, bytes=os.path.getsize(f)), f'saved {f} (private). Whoever reads it can no longer play this scenario blind')


@command('start', 'round', '2. start the round: revert, boot, press Start, forensics report, deep audit', VM, arg('--toolkit', metavar='BRANCH', help='toolkit branch to play (bf run then uses it too)'), WAIT, changes=True)
def start(ctx, a):
    """Reverts to 'practice', boots, presses Start and runs paste 1: the toolkit's read-only reports. The round's clock runs from here (150 min).
Also starts a replay, and tries again after a start that failed or was cancelled. When it is done: bf report VM, write the config, bf run VM CONFIG."""
    cfg = ctx.cfg
    tk = actions.check_branch(a.toolkit) if a.toolkit else actions.usual_toolkit(cfg, a.vm)

    def state():
        rec = lab.need_record(cfg, a.vm)
        if rec['status'] not in ('ready', 'played'):
            raise BfError(USAGE, f"{a.vm} is {rec['status']}, not ready", 'a round is open: finish it (bf run, bf score) or end it (bf void)' if rec['status'] == 'playing' else '')
    return vm_step(ctx, 'start', a.vm, [('one-step', state), ('protected', lambda: replay_only(ctx, a.vm)), ('slots', ctx.lab_check('check_slot', a.vm))], toolkit=tk, wait=a.wait,
                   before=lambda: actions.keep_toolkit(cfg, a.vm, tk))


def replay_only(ctx, vm):
    vmid = lab.need_record(ctx.cfg, vm)['vmid']
    if vmid in REPLAY_ONLY:
        check_replay_snapshot(vmid, [s['name'] for s in ctx.lab.pve.snapshots(vmid)])


@command('report', 'round', '3. read what the round shows a player: README, forensics, audits', arg('round', metavar='VM|ROUND', help='a VM (its newest round) or the name of a round folder'),
         arg('what', nargs='?', help=', '.join([*blind.PLAYER_FILES, *blind.ANSWER_FILES]) + ', or a file name. Without it: which files there are'))
def report(ctx, a):
    """The files a config is written from. Without a second word it lists them. debug, coverage and score hold answers: only after the score."""
    cfg = ctx.cfg
    d, rows = lab.find_round(cfg, a.round), lab.results(cfg)
    if a.what:
        f = blind.round_file(cfg, d, a.what, rows)
        with open(f, encoding='utf-8-sig', errors='replace') as h:
            text = h.read()
        return Result(dict(round=lab.base(d), file=os.path.basename(f), text=text), text.rstrip('\n'))
    word = {n: k for g in (blind.PLAYER_FILES, blind.ANSWER_FILES) for k, v in g.items() for n in v}
    done = bool(blind.scored_round(rows, d))
    fs = [dict(file=x, word=word.get(x), bytes=os.path.getsize(os.path.join(d, x)), afterScoreOnly=word.get(x) not in blind.PLAYER_FILES) for x in sorted(os.listdir(d)) if os.path.isfile(os.path.join(d, x))]
    au, rj = actions.audit_line(d), {}
    try:
        rj = read_json(os.path.join(d, 'round.json'))
    except (OSError, ValueError):
        pass
    left = int((epoch(rj['deadline']) - time.time()) / 60) if epoch(rj.get('deadline')) and not done else None
    t = [f"{lab.base(d)}: {'scored' if done else 'not scored yet'}" + (f', {max(0, left)} min left' if left is not None else ''),
         f"deep audit: {'not checked' if not au else 'complete' if au.get('complete') else 'NOT COMPLETE: ' + str(au.get('why'))}", '',
         table([[f['word'] or '', f['file'], f['bytes'], 'after the score' if f['afterScoreOnly'] else ''] for f in fs], ['word', 'file', 'bytes', ''])]
    return Result(dict(round=lab.base(d), folder=d, scored=done, minutesLeft=left, audit=au, files=fs), '\n'.join(t))


@command('config', 'round', '4. help with the config: an example, the guide, and a check of yours', VM, arg('--example', action='store_true', help="print the toolkit's example config"),
         arg('--guide', action='store_true', help='print the guide for writing one'), arg('--check', metavar='FILE', help='does this config parse (- reads it from standard input)'), sends='check')
def config(ctx, a):
    """A person or an AI writes the config, from the README and the reports only:
  bf report VM readme;  bf report VM forensics;  bf report VM audit;  bf report VM deep
  bf config VM --example > my.conf      (Windows: my.psd1)
  bf config VM --check my.conf"""
    cfg = ctx.cfg
    rec, win = lab.need_record(cfg, a.vm), cfg.side == 'windows'
    if a.check:
        f = save_config(cfg, a.vm, a.check)
        try:
            check_config(cfg, f)
        finally:
            os.unlink(f)
        return Result(dict(vm=a.vm, valid=True), 'it parses')
    ex = 'windows/cp-config.example.psd1' if win else 'freebsd/config.conf.example' if str(rec['os']).startswith('freebsd') else 'config.conf.example'
    guide = 'windows/CONFIG-FROM-README.md' if win else 'docs/config-from-readme-linux.md'
    if a.example or a.guide:
        f = os.path.join(cfg.toolkit, *(guide if a.guide else ex).split('/'))
        if not os.path.exists(f):
            raise BfError(NOT_FOUND, f'{f} is not there', 'bf update toolkit')
        text = read_text(f)
        return Result(dict(vm=a.vm, file=f, text=text), text.rstrip('\n'))
    return Result(dict(vm=a.vm, example=ex, guide=guide, read=['readme', 'questions', 'forensics', 'audit', 'deep']), config.__doc__)


def save_config(cfg, vm, given):
    """A copy of the config under the state folder: what the round played stays known, and a later edit does not change a running step."""
    text = read_text(given)
    if not text.strip() or len(text) > 200000 or '\0' in text:
        raise BfError(USAGE, 'the config is empty, too large or not text')
    f = os.path.join(cfg.state, 'configs', f"{check_name(vm)}-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{os.getpid()}{'.psd1' if cfg.side == 'windows' else '.conf'}")
    write_atomic(f, text)
    return f


def check_config(cfg, f):
    if cfg.side == 'windows':
        ps = "$ErrorActionPreference = 'Stop'; $PSStyle.OutputRendering = 'PlainText'; $null = Import-PowerShellDataFile -LiteralPath $env:BF_CONF"
        rc, _, err = run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', ps], env={**os.environ, 'BF_CONF': f})
    else:
        rc, _, err = run(['bash', '-n', f])
    if rc in (124, 127):
        raise BfError(CANNOT_CHECK, err)
    if rc:
        raise BfError(FAILED, 'the config does not parse: ' + ' '.join(blind.ANSI.sub('', err).replace(f, 'config').split())[:400])


@command('run', 'round', '5. play the config: fixes, settle, score, results row', VM, arg('config', metavar='CONFIG', help='config.conf or .psd1; - reads standard input'), NOTE, WAIT, changes=True, sends='config')
def run_round(ctx, a):
    """Paste 2: applies the toolkit with this config, waits until the score stands still, ends the round and writes its row to results.ndjson.
Exit 8 when the round ends as void (the scoring program is gone)."""
    cfg = ctx.cfg
    lab.need_record(cfg, a.vm)
    f, kept = save_config(cfg, a.vm, a.config), False
    try:
        r = vm_step(ctx, 'run', a.vm, [('one-step', lambda: need_before_paste_2(cfg, a.vm)), ('config', lambda: check_config(cfg, f))], env=dict(BF_CONF=f, BF_NOTE=a.note), toolkit=actions.toolkit_of(cfg, a.vm), wait=a.wait)
        kept = not a.dry_run
        return r
    finally:
        if not kept:
            os.unlink(f)


def need_open(cfg, vm):
    rec = lab.need_record(cfg, vm)
    if rec['status'] != 'playing':
        raise BfError(USAGE, f"{vm} has no open round (it is {rec['status']})", f'bf start {vm}')
    return rec


def need_before_paste_2(cfg, vm):
    rec = need_open(cfg, vm)
    if re.search(r'paste 2', rec['phase'], re.I) or lab.SETTLING.search(rec['phase']):
        raise refused('one-step', f"the fixes of {vm} have run or are running already (its phase is '{rec['phase']}'); they never run twice in a round", f'bf score {vm} collects the score')
    need_no_row(cfg, rec)


def need_no_row(cfg, rec):
    """One row per round, ever. A void round stays void: its scenario was not played."""
    rows = lab.rows_of_round(lab.results(cfg), rec['round'])
    if rows:
        raise BfError(USAGE, f"the round {lab.base(rec['round'])} {'ended as void' if rows[-1].get('void') else 'has its row'} already", 'bf results shows it; bf start plays the VM again')


@command('score', 'round', '   collect the score when bf run was interrupted', VM, NOTE, WAIT, changes=True)
def score(ctx, a):
    """Settles, ends the round and writes its row, without running the fixes again. Only for an open round that has no row yet: a second
row, a row for a void round, or a row after a start that failed would be a false score."""
    cfg = ctx.cfg

    def state():
        rec = lab.need_record(cfg, a.vm)
        if not rec['round'] or rec['status'] not in ('playing', 'played'):
            raise BfError(USAGE, f'{a.vm} has no round to score', f'bf start {a.vm}')
        need_no_row(cfg, rec)
        # Only a finished start sets 'playing'. In a VM that is 'played', any other phase means that the image was reverted since.
        if rec['status'] == 'played' and rec['phase'] and not lab.SETTLING.search(rec['phase']):
            raise BfError(USAGE, f"{a.vm} has no open round: its last start did not finish, or the round is void ({rec['phase']})", f'bf start {a.vm}')
    return vm_step(ctx, 'score', a.vm, [('one-step', state)], env=dict(BF_NOTE=a.note), toolkit=actions.toolkit_of(cfg, a.vm), wait=a.wait)


@command('void', 'round', '   end a round without a score', VM, arg('--reason', required=True), changes=True, confirm=lambda a: f'End the open round of {a.vm} as void: it will never have a score.')
def void(ctx, a):
    """For a round that cannot be scored, or a start that failed. Writes a row with void: true and the reason, as the pipeline does when the scoring program is lost.
Nothing counts it, and its scenario still counts as unplayed."""
    cfg = ctx.cfg
    if not a.reason.strip():
        raise BfError(USAGE, '--reason is empty')
    done = {lab.base(r.get('dir')) for r in lab.results(cfg)}
    d = next((x for x in lab.round_dirs(cfg, a.vm)[-1:] if lab.base(x) not in done), '')

    def state():
        st = lab.outcome(lab.need_record(cfg, a.vm), lab.results(cfg))
        if st not in ('in a round', lab.NOT_STARTED):
            raise BfError(USAGE, f'{a.vm} is {st}: there is no open round to end')
        if d and os.path.exists(os.path.join(d, 'score.json')) and not engine_gone(ctx, a.vm):
            raise refused('void', 'this round has a score, so it cannot be called void', f'bf score {a.vm} writes its row. When the scoring program is gone, bf void works')
    return vm_step(ctx, 'void', a.vm, [('void', state)], needs_live=False, env=dict(BF_NOTE=' '.join(a.reason.split()), BF_DIR=d), ask=question(a))


def engine_gone(ctx, vm):
    """True only when the VM itself says that the scoring program does not answer and its file or service is gone, or the VM is gone.
    Then nobody can write the row any more, and only void frees the VM."""
    if ctx.lab.pve.live(lab.need_record(ctx.cfg, vm)['vmid']) is None:
        return True
    d = look_inside(ctx, 'engine', vm)
    return d.get('answers') is False and bool(d.get('service')) and (d.get('file') is False or str(d['service']).lower() not in ('running', 'startpending', 'active', 'activating', 'reloading'))


@command('engine', 'round', '   is the scoring program in the VM still there and answering', VM)
def engine(ctx, a):
    d = look_inside(ctx, 'engine', a.vm)
    return Result(dict(vm=a.vm, **d), 'it answers' if d.get('answers') else f"it does NOT answer (service {d.get('service') or 'unknown'}, program file {d.get('file')})", OK if d.get('answers') else FAILED)


@command('overlay', 'round', '   copy unpublished Windows toolkit files into an open round', VM, arg('files', nargs='+', metavar='FILE', help='file names in the windows folder of the toolkit checkout'), changes=True)
def overlay(ctx, a):
    """Between bf start and bf run, to try a fix before it is committed. The results row then says overlay: true.
Linux and FreeBSD rounds play a branch instead: bf start VM --toolkit BRANCH."""
    cfg = ctx.cfg
    if cfg.side != 'windows':
        raise BfError(USAGE, 'overlays are for Windows rounds', 'commit to a local toolkit branch and use bf start VM --toolkit BRANCH')
    for f in a.files:
        if not re.fullmatch(r'\w[\w.-]*\.(ps1|psm1|psd1|py|txt)', f) or not os.path.isfile(os.path.join(cfg.toolkit, 'windows', f)):
            raise BfError(NOT_FOUND, f'no file {f} in {cfg.toolkit}/windows')
    return vm_step(ctx, 'overlay', a.vm, [('one-step', lambda: need_open(cfg, a.vm))], body=dict(files=a.files), env=dict(BF_TOOLKIT=cfg.toolkit), toolkit=actions.toolkit_of(cfg, a.vm))


@command('reaudit', 'round', '   run the deep audit (or the forensics report) again in an open round', VM, arg('what', nargs='?', choices=['deep', 'forensics'], default='deep'), WAIT, changes=True)
def reaudit(ctx, a):
    """For a fix copied in with bf overlay. Saves audit-rerun.txt (or forensics-rerun.txt) in the round folder: bf report VM rerun (the newer of the two)"""
    if a.what == 'forensics' and ctx.cfg.side != 'windows':
        raise BfError(USAGE, 'the forensics report alone is for Windows; the deep audit covers Linux and FreeBSD')
    return vm_step(ctx, 'reaudit', a.vm, [('one-step', lambda: need_open(ctx.cfg, a.vm))], body=dict(what=a.what), toolkit=actions.toolkit_of(ctx.cfg, a.vm), wait=a.wait)


# ================================================================ after the score
def tool(cfg, name):
    return [sys.executable, os.path.join(cfg.code_dir, 'tools', name)]


def passed_on(argv, as_json=False, timeout=300):
    rc, out, err = run(argv + (['--json'] if as_json else []), timeout=timeout)
    if rc:
        raise BfError(FAILED, (err.strip() or out.strip() or f'exit code {rc}')[-800:])
    if as_json:
        try:
            return Result(dict(report=json.loads(out)))
        except ValueError:
            pass
    return Result(dict(text=out), out.rstrip())


def would_run(argv):
    return Result(dict(dryRun=True, wouldRun=argv), 'would run: ' + shlex.join(argv))


@command('misses', 'after', 'missed checks: of one round, or by type over all rounds', arg('round', nargs='?', metavar='VM|ROUND'), arg('--platform', choices=['windows', 'linux', 'freebsd']),
         arg('--by', choices=['day', 'week', 'month']), arg('--since', metavar='YYYY-MM-DD'), arg('--kind', choices=['first', 'replay']))
def misses(ctx, a):
    """With a VM or round: the checks it missed, once it is scored and unless it is held-out.
Without: where points are lost, by type and time (tools/misses.py), which names no check and no answer."""
    cfg = ctx.cfg
    if a.round:
        row = blind.need_answers_open(cfg, lab.find_round(cfg, a.round), lab.results(cfg), 'the list of misses')
        m = row.get('misses') or []
        return Result(dict(round=lab.base(row.get('dir')), score=row.get('score'), max=row.get('max'), misses=m), '\n'.join([f"{lab.base(row.get('dir'))}: {row.get('score')}/{row.get('max')}", *map(str, m)]))
    argv = tool(cfg, 'misses.py') + [cfg.results]
    for k in ('platform', 'by', 'since', 'kind'):
        if getattr(a, k):
            argv += [f'--{k}={getattr(a, k)}']
    return passed_on(argv, a.json)


@command('coverage', 'after', 'what the deep audit showed of the scored checks; settle an unsure one', arg('round', nargs='?', metavar='VM|ROUND'),
         arg('--settle', nargs=2, metavar=('CHECK', 'ANSWER'), help='ANSWER: flagged, shown, not-shown or not-applicable'), arg('--backfill', metavar='YYYY-MM-DD', help='make the numbers for older rounds since this day'),
         changes=lambda a: bool(a.settle or a.backfill))
def coverage(ctx, a):
    """tools/audit.py: every check of a scored round with flagged, shown, not shown or unsure."""
    cfg, py = ctx.cfg, tool(ctx.cfg, 'audit.py')
    if a.backfill:
        if not re.fullmatch(r'\d{4}-\d\d-\d\d', a.backfill):
            raise BfError(USAGE, '--backfill needs a day: YYYY-MM-DD')
        argv = py + ['backfill', cfg.results, '--out', os.path.join(cfg.pve_dir, 'audit-backfill.ndjson'), '--scenarios', cfg.scenarios, '--bluefire', cfg.exe, '--toolkit', cfg.toolkit, '--since', a.backfill]
        return would_run(argv) if a.dry_run else passed_on(argv, timeout=1800)
    if not a.round:
        raise BfError(USAGE, 'which round?')
    d = lab.find_round(cfg, a.round)
    blind.need_answers_open(cfg, d, lab.results(cfg), 'the audit coverage')
    if a.settle:
        if a.settle[1] not in ('flagged', 'shown', 'not-shown', 'not-applicable') or a.settle[0].startswith('-'):
            raise BfError(USAGE, 'the answer is flagged, shown, not-shown or not-applicable')
        argv = py + ['settle', d, *a.settle]
        return would_run(argv) if a.dry_run else passed_on(argv)
    return passed_on(py + ['show', d])


@command('key', 'after', 'fetch the answer key of a scored round', VM, changes=True)
def key(ctx, a):
    """Saves coach-keys/<vm>.key.html in the blind tree. The pipeline does this itself after a score; this is for when it could not."""
    cfg = ctx.cfg

    def scored():                                                   # fetching the key ends the round on the image: never during a replay
        rows = lab.results(cfg)
        blind.need_answers_open(cfg, lab.find_round(cfg, a.vm), rows, 'the answer key')
        st = lab.outcome(lab.need_record(cfg, a.vm), rows)
        if st != 'scored':
            raise refused('blind', f'{a.vm} is {st}, not scored')
    return vm_step(ctx, 'key', a.vm, [('blind', scored)])


@command('delete', 'after', 'delete a scored, void or failed practice VM, with its snapshots', VM, changes=True, confirm=lambda a: f'Delete {a.vm} and its snapshots for good.')
def delete(ctx, a):
    """Only a VM this pipeline recorded, never a template or a protected VM. Name and number are checked in Proxmox right before the delete.
The round folder, the results row and the round log stay."""
    cfg = ctx.cfg
    rec = lab.record(cfg, a.vm)
    if not rec or not isinstance(rec['vmid'], int) or rec['vmid'] in NEVER_DELETE:
        check_delete(cfg.side, a.vm, rec, None, '')                 # refuses before there is a command line at all
    gone = ctx.lab.pve.live(rec['vmid']) is None

    def may():
        now, rows = lab.record(cfg, a.vm), lab.results(cfg)         # read again each time: it may have changed since the question
        if not now or now['vmid'] != rec['vmid']:
            raise refused('delete', f'the record of {a.vm} changed just now')
        live = ctx.lab.pve.live(rec['vmid'])
        check_delete(cfg.side, a.vm, now, live, lab.outcome(now, rows), lab.missing_files(now, rows))
        if (live is None) != gone:
            raise BfError(CANNOT_CHECK, f'{a.vm} appeared or disappeared just now; nothing was deleted', rule='delete')
    return vm_step(ctx, 'delete', a.vm, [('delete', may)], body=dict(gone=gone), needs_live=False, ask=question(a))


# ================================================================ VMs
@command('snapshots', 'vm', 'snapshots of a VM', VM)
def snapshots(ctx, a):
    rec = lab.need_record(ctx.cfg, a.vm)
    if rec['vmid'] not in HANDS_OFF:
        ctx.lab.check_match(rec)
    s = [dict(name=x['name'], time=utc(x['time']) if x['time'] else None) for x in ctx.lab.pve.snapshots(rec['vmid'])]
    return Result(dict(vm=a.vm, snapshots=s), table([[x['name'], x['time']] for x in s], ['snapshot', 'made']) or 'none')


@command('snapshot', 'vm', 'keep the present state of a VM', VM, arg('name', help='for example prereplay-20261223, needed before a replay of an old protected VM'), arg('--note', default=''), changes=True)
def snapshot(ctx, a):
    """There is no command that deletes a snapshot: it goes with its VM."""
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9-]{1,39}', a.name) or a.name.lower() in ('current', 'practice'):
        raise BfError(USAGE, "a snapshot name starts with a letter, has at most 40 letters, digits and dashes, and is not 'practice'")
    rec = lab.need_record(ctx.cfg, a.vm)

    def new():
        if a.name in [s['name'] for s in ctx.lab.pve.snapshots(rec['vmid'])]:
            raise BfError(USAGE, f'{a.vm} has a snapshot {a.name} already')
    return vm_step(ctx, 'snapshot', a.vm, [('one-step', new)], body=dict(snapshot=a.name), env=dict(BF_NOTE=a.note or f'made with bf by {ctx.operator}'))


@command('rollback', 'vm', 'put a VM back to a snapshot and leave it switched off', VM, arg('--to', default='practice', metavar='SNAPSHOT'), changes=True, confirm=lambda a: f'Put {a.vm} back to {a.to}: everything since then is lost.')
def rollback(ctx, a):
    """bf start does this by itself. By hand it is refused while a build runs or a round is open."""
    cfg = ctx.cfg
    check_name(a.to, 'snapshot')

    def state():
        rec = lab.need_record(cfg, a.vm)
        names = [s['name'] for s in ctx.lab.pve.snapshots(rec['vmid'])]
        if a.to not in names:
            raise BfError(NOT_FOUND, f"{a.vm} has no snapshot {a.to} (it has {', '.join(names) or 'none'})")
        check_replay_snapshot(rec['vmid'], names)
        st = lab.outcome(rec, lab.results(cfg))
        if st in ('in a round', 'building', lab.NOT_STARTED):
            raise refused('one-step', f'{a.vm} is {st}', 'bf start goes back by itself; or end the round first: bf score or bf void')
    return vm_step(ctx, 'rollback', a.vm, [('protected', state)], body=dict(snapshot=a.to), ask=question(a))


@command('power', 'vm', 'switch a VM on or off', arg('what', choices=['on', 'off']), VM, arg('--hard', action='store_true', help='off: pull the plug instead of shutting down'), changes=True)
def power(ctx, a):
    """off frees the slot of a scored VM. While a round is open or a build runs it needs --yes. on needs a free slot."""
    on, st = a.what == 'on', lab.outcome(lab.need_record(ctx.cfg, a.vm), lab.results(ctx.cfg))
    checks = [('protected', lambda: replay_only(ctx, a.vm)), ('slots', ctx.lab_check('check_slot', a.vm))] if on else []
    return vm_step(ctx, 'power', a.vm, checks, body=dict(on=on, hard=a.hard), takesSlot=on, ask=f'{a.vm} is {st}: switching it off spoils that.' if not on and st in ('in a round', 'building', lab.NOT_STARTED) else None)


@command('guest', 'vm', 'run a script inside a VM and show its output, after its score', VM, arg('script', metavar='FILE', help='PowerShell (Windows) or bash; - reads standard input'), arg('--seconds', type=int, default=60), changes=True, sends='script')
def guest(ctx, a):
    """For finding out why a check was missed. It could read answers, so it is refused until this VM's round is scored."""
    cfg = ctx.cfg

    def scored():
        rec, rows = lab.need_record(cfg, a.vm), lab.results(cfg)
        if not blind.vm_scored(cfg, rec, rows) or lab.outcome(rec, rows) != 'scored':
            raise refused('blind', f'{a.vm} has no scored round, its scenario is being played, or it is held-out: a script inside it could show answers')
    if not 1 <= a.seconds <= 1500:
        raise BfError(USAGE, '--seconds is 1 to 1500')
    text = read_text(a.script)
    if not text.strip():
        raise BfError(USAGE, 'the script is empty')
    f = os.path.join(cfg.state, 'tmp', f'guest-{os.getpid()}')
    write_atomic(f, text)
    try:
        return vm_step(ctx, 'guest', a.vm, [('blind', scored)], body=dict(seconds=a.seconds), env=dict(BF_SCRIPT=f))
    finally:
        os.unlink(f)


@command('template', 'vm', 'OS templates: list, new, finish', arg('action', nargs='?', default='list', choices=['list', 'new', 'finish']), arg('os', nargs='?'), WAIT, changes=lambda a: a.action != 'list')
def template(ctx, a):
    """new OS installs one from the vendor ISO (30-60 min, takes a slot and disk); finish OS checks it and makes it the template new VMs clone.
bf never deletes a template."""
    cfg = ctx.cfg
    if a.action == 'list':
        d = [dict(os=k, vmid=v, state=s) for s, m in (('in use', 'templates'), ('being installed', 'newTemplates')) for k, v in (cfg.pve.get(m) or {}).items()]
        return Result(dict(templates=d), table([[x['os'], x['vmid'], x['state']] for x in d], ['os', 'VM', '']))
    check_name(a.os or '', 'os')
    name, gb = actions.template_vm(cfg, a.os), actions.template_gb(cfg, a.os)
    if a.action == 'finish':
        def installing():
            v = ctx.lab.vms.get((cfg.pve.get('newTemplates') or {}).get(a.os))
            if not v or v['name'] != name or v['pool'] != SIDES[cfg.side].pool:
                raise BfError(NOT_FOUND, f'no {a.os} template is being installed on this side', f'bf template new {a.os}')
        # It may switch the VM on to check it, so it needs a slot unless the VM has one already.
        return step(ctx, 'finish', [('pools', installing), ('slots', ctx.lab_check('check_slot', name))], actions.ps(cfg, actions.body(cfg, 'finish', os=a.os)), env=actions.ps_env(cfg), wait=a.wait, about=a.os, template=name)
    return step(ctx, 'template', [('slots', ctx.lab_check('check_slot')), ('disk', ctx.lab_check('check_disk', gb))], actions.ps(cfg, actions.body(cfg, 'template', os=a.os)), env=actions.ps_env(cfg), wait=a.wait, needGb=gb, about=a.os, template=name)
