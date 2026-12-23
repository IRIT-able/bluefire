"""Commands about who drives, and upkeep: owner, agent, watchdog, takeover, updates, publishing, tests, backups, dashboard, round log."""
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time

from . import actions, publish, remote
from .commands import Result, WAIT, arg, command, pwsh_env, question, step
from .core import BfError, CANNOT_CHECK, FAILED, LOCKED, NOT_FOUND, OK, REFUSED, USAGE, epoch, halfway, read_json, run
from .look import watchdog_view


def would_run(argv):
    return Result(dict(dryRun=True, wouldRun=argv), 'would run: ' + shlex.join(argv))


# ================================================================ who drives
@command('owner', 'who', 'who drives which side')
def owner(ctx, a):
    h = ctx.owner.holder()
    return Result(dict(owner=h, you=ctx.operator), f"{ctx.cfg.side}: {h['operator'] or 'free'}" + (f" since {h['since']}" if h['since'] else '') + f" ({h['why']})\nyou are {ctx.operator}")


@command('claim', 'who', 'hold this side for yourself', arg('--why', default=''), arg('--take', metavar='WHY', help='take it from the operator who holds it now'), changes=True,
         confirm=lambda a: 'Take this side from whoever holds it now.')
def claim(ctx, a):
    """The first command that changes something claims a free side by itself. --take is for a holder who is gone, never while their job runs.
The Claude agent cannot be pushed out this way: bf agent stop "why" first."""
    h = ctx.owner.holder()
    taking = a.take and h['how'] == 'claim' and h['operator'] != ctx.operator
    if taking:
        ctx.confirm(f"Take the {ctx.cfg.side} side from {h['operator']}.")
    with ctx.store.lock():
        if taking:
            busy = [j['id'] for j in ctx.store.active() if j['operator'] == h['operator']]
            if busy:
                raise BfError(LOCKED, f"{h['operator']} still has running jobs: {', '.join(busy)}", 'bf wait, or ask them', 'owner')
        else:
            ctx.owner.check(ctx.operator)
        if not a.dry_run and h['how'] != 'agent':                    # the agent holds its side by running; it needs no record
            ctx.owner.claim(ctx.operator, f"taken from {h['operator']}: {a.take}" if taking else a.why)
    return Result(dict(owner=ctx.owner.holder()), f"the {ctx.cfg.side} side {'would be' if a.dry_run else 'is'} held by {ctx.operator}")


@command('release', 'who', 'let go of this side', changes=True)
def release(ctx, a):
    with ctx.store.lock():
        c = ctx.owner.claim_record()
        if c and c.get('operator') != ctx.operator:
            raise BfError(LOCKED, f"{c.get('operator')} holds this side, not {ctx.operator}", 'only the holder lets go; bf claim --take "why" takes it over', 'owner')
        if not a.dry_run:
            ctx.owner.release()
    js = [j['id'] for j in ctx.store.active()]
    text = 'nobody held it through bf' if not c else 'would be released' if a.dry_run else 'released'
    return Result(dict(released=bool(c) and not a.dry_run, runningJobs=js), text + (f'; still running: {", ".join(js)}' if js else ''))


@command('agent', 'who', 'the Claude agent on a controller: status, stop, start', arg('action', nargs='?', default='status', choices=['status', 'stop', 'start']),
         arg('text', nargs='?', default='', help='stop: why. start: what to tell it'), changes=lambda a: a.action != 'status',
         confirm=lambda a: 'Stop the Claude agent on this side.' if a.action == 'stop' else 'Start the Claude agent and give it this side.')
def agent(ctx, a):
    """stop uses the watchdog's stop-agent, so nothing brings the agent back; steps it started go on. start uses start-agent, which also
switches the watchdog's repairs on again; it is refused while another operator holds the side or has a job running."""
    cfg = ctx.cfg
    st, text = ctx.owner.agent()
    if a.action == 'status':
        return Result(dict(agent=st, text=text), f'{st}: {text}')
    tool = os.path.join(cfg.watchdog, f'{a.action}-agent')
    if not os.path.exists(tool):
        raise BfError(NOT_FOUND, f'no {tool} on this machine')
    argv = [tool] + ([a.text] if a.text.strip() else [])
    if a.action == 'stop' and len(argv) == 1:
        raise BfError(USAGE, 'say why: bf agent stop "Grok takes over until Friday"')
    if a.action == 'start':
        c = ctx.owner.claim_record()
        if c and c.get('operator') not in (ctx.operator, 'claude'):
            raise BfError(LOCKED, f"{c.get('operator')} holds this side", 'they must let go first: bf release', 'owner')
        js = [j['id'] for j in ctx.store.active() if j['operator'] != 'claude']
        if js:
            raise BfError(LOCKED, f'jobs are still running: {", ".join(js)}', 'wait for them (bf wait), then start the agent', 'owner')
    if a.dry_run:
        return would_run(argv)
    ctx.confirm(question(a))
    rc, out, err = run(argv, timeout=180)
    if rc == 0 and a.action == 'start':
        ctx.owner.release()
    return Result(dict(output=(out + err).strip(), agent=ctx.owner.agent()[0]), (out + err).strip(), OK if rc == 0 else FAILED)


@command('hold-slots', 'who', 'tell the watchdog that slots stay empty on purpose', arg('why', help="the reason, or 'off' to end it"), arg('minutes', nargs='?', type=int, default=60), changes=True)
def hold_slots(ctx, a):
    argv = [os.path.join(ctx.cfg.watchdog, 'hold-slots')] + (['off'] if a.why == 'off' else [a.why, str(a.minutes)])
    ctx.owner.check(ctx.operator)
    if a.dry_run:
        return would_run(argv)
    rc, out, err = run(argv, timeout=30)
    return Result(dict(output=(out + err).strip()), (out + err).strip(), {0: OK, 2: USAGE}.get(rc, FAILED))


@command('watchdog', 'who', 'the stuck-VM watchdog: status, events, pause, resume', arg('action', nargs='?', default='status', choices=['status', 'events', 'pause', 'resume']),
         arg('--last', type=int, default=20, help='events: how many'), changes=lambda a: a.action in ('pause', 'resume'))
def watchdog(ctx, a):
    """pause stops its repairs and keeps the alerts and the agent. resume ends that. An agent stopped with bf agent stop comes back with bf agent start."""
    w = ctx.cfg.watchdog
    f = os.path.join(w, 'PAUSE')
    if a.action == 'status':
        rc, out, _ = run([os.path.join(w, 'status')], timeout=60)
        if rc in (124, 126, 127):
            raise BfError(CANNOT_CHECK, f'no watchdog answers in {w}')
        return Result(dict(watchdog=watchdog_view(ctx.cfg), text=out.rstrip()), out.rstrip())
    if a.action == 'events':
        try:
            with open(os.path.join(w, 'events.ndjson'), encoding='utf-8', errors='replace') as h:
                ev = [json.loads(x) for x in h if x.startswith('{')][-a.last:]
        except (OSError, ValueError) as e:
            raise BfError(CANNOT_CHECK, f'cannot read the events: {type(e).__name__}') from None
        return Result(dict(events=ev), '\n'.join(f"{x.get('ts')}  {x.get('severity')}  {x.get('code')}  {x.get('state')}  {x.get('message')}" for x in ev))
    try:
        p = read_json(f)
        by_stop = isinstance(p, dict) and p.get('agent')
    except (OSError, ValueError):                                   # absent or empty
        by_stop = False
    if by_stop:
        raise BfError(LOCKED, 'the agent was stopped on purpose, and that keeps the repairs paused', 'bf agent start ends both', 'owner')
    ctx.owner.check(ctx.operator)
    if not a.dry_run:
        if a.action == 'pause':
            open(f, 'a').close()
        elif os.path.exists(f):
            os.unlink(f)
    return Result(dict(paused=os.path.exists(f)), f"repairs {'would be' if a.dry_run else 'are'} {'paused' if a.action == 'pause' else 'on'}")


# ---------------------------------------------------------------- on the grok-crew machine
def on_crew(ctx):
    if not os.path.exists(ctx.cfg.crew) or not {'windows', 'linux'} <= set(ctx.cfg.remotes):
        raise BfError(USAGE, 'this runs on the machine that has grok-crew and knows both controllers', 'see "Take over and hand back" in docs/BF-AGENTS.md')


def crew(ctx, *argv):
    rc, out, err = run([ctx.cfg.crew, *argv], timeout=180)
    return rc, (out + err).strip()


def both_sides(ctx, argv, changes=True, done=''):
    """The same command on both controllers; stops at the first that fails. done: what was changed before this, if anything."""
    out = {}
    for s in ('windows', 'linux'):
        try:
            code, text = remote.call(ctx.cfg, s, [argv[0], '--json', '--as', ctx.operator, *argv[1:]], capture=True, changes=changes)
        except BfError as e:
            raise halfway(e, done) if done else e
        try:
            out[s] = json.loads(text)
        except ValueError:
            out[s] = dict(error=dict(message=text[-300:]))
        if code:
            e = BfError(code if 0 < code < 9 else FAILED, f"{s}: {(out[s].get('error') or {}).get('message') or out[s].get('output') or 'failed'}", 'the steps after this one were not taken; the same command goes on from there')
            raise halfway(e, done) if done else e
        if changes:
            done = done or f"bf {' '.join(argv[:2])} is done on the {s} side"
    return out


def in_the_way(ctx, allowed):
    """Raises when a side is held by somebody else than the agent or the allowed operator: asked before anything is changed."""
    for s, d in both_sides(ctx, ['owner'], changes=False).items():
        h = d.get('owner') or {}
        if h.get('how') == 'unknown':
            raise BfError(CANNOT_CHECK, f"{s}: {h.get('why')}", 'nothing was changed', 'owner')
        if h.get('claim') not in (None, 'claude', *allowed):
            raise BfError(LOCKED, f"the {s} side is held by {h['claim']}", f"nothing was changed. {h['claim']} lets go with: bf release --side {s}", 'owner')


@command('takeover', 'who', 'Grok (or a person) takes the pipeline from Claude', arg('--reason', required=True), arg('--check', action='store_true', help='only look: what is in the way'),
         arg('--force', action='store_true', help='passed to crew takeover: ignore the leftovers it lists'), changes=lambda a: not a.check, anywhere=True,
         confirm=lambda a: 'Stop the Claude agents on both controllers and make Grok the owner of the pipeline.')
def takeover(ctx, a):
    """Runs on the grok-crew machine, by a person (crew does not let a Grok session change the owner):
stops the Claude agent on both controllers, records Grok as the owner (crew takeover), and holds both sides for grok.
When a step fails, the same command goes on from there."""
    on_crew(ctx)
    why = 'Grok takes over: ' + a.reason
    in_the_way(ctx, ['grok'])
    already = crew(ctx, 'owner', '--is', 'grok')[0] == 0               # a second try after a step that failed: crew refuses to do it twice
    if a.check or a.dry_run:
        both_sides(ctx, ['agent', 'stop', why, '--dry-run'], changes=False)
        rc, out = (0, 'crew says that grok owns the pipeline already') if already else crew(ctx, 'takeover', '--check', '--reason', a.reason)
        if a.check:
            return Result(dict(output=out), out, OK if rc == 0 else FAILED)
        plan = ['on both controllers: ' + shlex.join(['bf', 'agent', 'stop', why, '--yes']), shlex.join(['crew', 'takeover', '--reason', a.reason] + ['--force'] * a.force), 'on both controllers: bf claim --as grok']
        return Result(dict(dryRun=True, plan=plan, crew=out), '\n'.join(['would run:', *plan, '', 'crew says now, while the agents still run:', out]))
    ctx.confirm(question(a))
    agents = both_sides(ctx, ['agent', 'stop', why, '--yes'])
    rc, out = (0, 'crew: grok owns the pipeline already') if already else crew(ctx, 'takeover', '--reason', a.reason, *['--force'] * a.force)
    if rc:
        raise BfError(FAILED, 'the agents are stopped, but crew did not change the owner: ' + out[-600:], 'finish or clear what it lists, then run bf takeover again, with --force for leftovers')
    ctx.operator = 'grok'
    both_sides(ctx, ['claim', '--why', a.reason], done='the agents are stopped and crew has grok as the owner')
    return Result(dict(owner='grok', agents=agents, crew=out), out + '\nboth sides are held by grok')


@command('handback', 'who', 'give the pipeline back to Claude', arg('--reason', required=True), arg('--stop-all', action='store_true', help='passed to crew handback: stop its sessions now, which can cut a round short'),
         changes=True, anywhere=True, confirm=lambda a: 'Stop the Grok sessions, make Claude the owner again and start the Claude agents.')
def handback(ctx, a):
    """Runs on the grok-crew machine: crew handback (it writes a note and refuses while a session still works), lets go of both sides,
and starts the Claude agents with that note. When a step fails, the same command goes on from there."""
    on_crew(ctx)
    plan = [shlex.join(['crew', 'handback', '--reason', a.reason] + ['--stop-all'] * a.stop_all), 'on both controllers: bf release --as grok',
            'on both controllers: bf agent start "The pipeline is yours again. <the note>" --yes']
    busy = {s: [j['id'] for j in d.get('jobs', []) if j['state'] in ('queued', 'running')] for s, d in both_sides(ctx, ['jobs', '--all'], changes=False).items()}
    in_the_way(ctx, ['grok'])
    if any(busy.values()):
        raise BfError(LOCKED, 'jobs are still running: ' + ', '.join(j for x in busy.values() for j in x), 'bf wait, then hand back', 'owner')
    if a.dry_run:
        return Result(dict(dryRun=True, plan=plan), '\n'.join(['would run:', *plan]))
    ctx.confirm(question(a))
    if crew(ctx, 'owner', '--is', 'claude')[0]:                      # already done when this is the second try
        rc, out = crew(ctx, 'handback', '--reason', a.reason, *['--stop-all'] * a.stop_all)
        if rc:
            raise BfError(FAILED, 'crew did not hand back: ' + out[-600:], 'let its sessions finish, then run it again')
    m = re.search(r'hand-back note: (\S+)', crew(ctx, 'owner')[1])
    text = ''
    if m and os.path.exists(m.group(1)):
        with open(m.group(1), encoding='utf-8', errors='replace') as h:
            text = ' '.join(h.read().split())[:3000]
    ctx.operator = 'grok'
    both_sides(ctx, ['release'], done='crew has claude as the owner')
    out = both_sides(ctx, ['agent', 'start', f'The pipeline is yours again. {a.reason}. {text}'.strip(), '--yes'], done='crew has claude as the owner and both sides are free')
    return Result(dict(owner='claude', note=m and m.group(1), agents=out), 'Claude owns the pipeline again and both agents are running')


# ================================================================ upkeep
@command('update', 'care', 'fast-forward the scripts or the toolkit, or install a new engine', arg('what', choices=['scripts', 'toolkit', 'engine']), arg('--platform', choices=['windows', 'linux', 'freebsd'], help='engine: which one'),
         arg('--from', dest='source', metavar='DIR', help='engine: a folder with ready binaries; default: build them from the scripts checkout'), changes=True)
def update(ctx, a):
    """scripts   the bluefire checkout, to the public main. Only a fast-forward, never over local commits or changes, never while a step runs
toolkit   the toolkit branch the rounds copy (Linux) or overlay from (Windows), the same way
engine    new bluefire and bluefire-engine for the images built from now on. The old ones are kept in dist/<platform>-old-<date>.
          Windows binaries keep their symbols: Defender removed the stripped ones as a false alarm"""
    cfg = ctx.cfg
    with ctx.store.lock():
        bad = []
        for rule, fn in (('owner', lambda: ctx.owner.check(ctx.operator)), ('one-step', lambda: idle(ctx))):
            try:
                fn()
            except BfError as e:
                if not a.dry_run:
                    raise
                bad.append((rule, e))
        r = update_engine(ctx, a) if a.what == 'engine' else update_repo(ctx, a, cfg.checkout if a.what == 'scripts' else cfg.toolkit)
    if bad:
        r.data['refused'] = [dict(rule=k, **{x: y for x, y in e.as_dict().items() if x != 'rule'}) for k, e in bad]
        r.text = '\n'.join([f'NO  {k}: {e.message}' for k, e in bad] + [r.text])
        r.code = bad[0][1].code
    return r


def idle(ctx):
    js = [f"job {j['id']}" for j in ctx.store.active()] + [f"process {p['pid']}" for p in ctx.lab.foreign]
    if js:
        raise BfError(LOCKED, f'pipeline steps are running: {", ".join(js)}', 'they load these files; wait for their end', 'one-step')


def update_repo(ctx, a, path):
    repo = publish.Repo(path)
    rem = repo.remote()
    new = repo.remote_refs(rem).get('refs/heads/main')
    if not new:
        raise BfError(CANNOT_CHECK, f'{rem} has no branch main')
    here = repo.git('rev-parse', '--abbrev-ref', 'HEAD')[1].strip()
    branch = here if a.what == 'scripts' else (ctx.cfg.toolkit_branch or (ctx.cfg.side == 'linux' and ctx.cfg.pve.get('cpBranch')) or here)
    old = repo.commit(branch)
    if a.dry_run and repo.git('cat-file', '-e', new + '^{commit}')[0]:
        return Result(dict(what=a.what, branch=branch, old=old[:7], commit=new[:7], changed=False, dryRun=True), f'{branch}: {old[:7]} -> {new[:7]} if that is a fast-forward (dry run, nothing was fetched)')
    repo.need('fetch', '--no-tags', rem, 'refs/heads/main')
    if repo.git('merge-base', '--is-ancestor', new, old)[0] == 0:
        return Result(dict(what=a.what, branch=branch, commit=old[:7], changed=False), f'{branch} has everything from {rem}/main already ({old[:7]})')
    if repo.git('merge-base', '--is-ancestor', old, new)[0]:
        raise BfError(REFUSED, f'{branch} has commits of its own, so it cannot be fast-forwarded', f'merge {rem}/main into it by hand, and test it')
    if branch == here and repo.need('status', '--porcelain', '-uno').strip():
        raise BfError(REFUSED, f'{path} has local changes', 'commit them or put them aside first')
    if not a.dry_run:                                               # without a +, git itself refuses anything but a fast-forward
        repo.need(*(['merge', '--ff-only', new] if branch == here else ['fetch', '.', f'{new}:refs/heads/{branch}']), code=FAILED)
    return Result(dict(what=a.what, branch=branch, old=old[:7], commit=new[:7], changed=not a.dry_run, dryRun=a.dry_run), f"{branch}: {old[:7]} -> {new[:7]}{' (dry run)' if a.dry_run else ''}")


def update_engine(ctx, a):
    cfg, p = ctx.cfg, a.platform
    if not p:
        raise BfError(USAGE, 'which engine? --platform windows, linux or freebsd')
    files = [n + ('.exe' if p == 'windows' else '') for n in ('bluefire', 'bluefire-engine')]
    dst = os.path.join(cfg.blind, 'dist', p)
    old = f"{dst}-old-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}"
    if a.dry_run:
        return Result(dict(dryRun=True, platform=p, to=dst, keepsOldIn=old), f"would {'copy ' + a.source if a.source else 'build from ' + cfg.checkout} into {dst}, and keep the present files in {old}")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=f'{p}-new-', dir=os.path.dirname(dst))
    try:
        if a.source:
            for f in files:
                if not os.path.isfile(os.path.join(a.source, f)):
                    raise BfError(NOT_FOUND, f'no {f} in {a.source}')
                shutil.copy2(os.path.join(a.source, f), tmp)
        else:
            rc, _, err = run(['go', 'build', '-mod=vendor', '-trimpath', *([] if p == 'windows' else ['-ldflags', '-s -w']), '-o', tmp + os.sep, './cmd/bluefire', './cmd/bluefire-engine'],
                             timeout=900, cwd=cfg.checkout, env=dict(os.environ, GOOS=p, GOARCH='amd64', CGO_ENABLED='0'))
            if rc:
                raise BfError(FAILED, 'the build failed: ' + err.strip()[-400:])
        for f in files:
            with open(os.path.join(tmp, f), 'rb') as h:
                if not h.read(4).startswith(b'MZ' if p == 'windows' else b'\x7fELF'):
                    raise BfError(FAILED, f'{f} is not a {p} program')
            os.chmod(os.path.join(tmp, f), 0o755)
        if p == 'linux' and run([os.path.join(tmp, 'bluefire'), 'version'])[0]:
            raise BfError(FAILED, 'the new bluefire does not run here')
        os.chmod(tmp, 0o755)
        if os.path.isdir(dst):
            os.rename(dst, old)
        os.rename(tmp, dst)
    except BaseException:                                           # leave what was there
        shutil.rmtree(tmp, ignore_errors=True)
        if os.path.isdir(old) and not os.path.isdir(dst):
            os.rename(old, dst)
        raise
    kept = os.path.isdir(old)
    return Result(dict(platform=p, to=dst, old=old if kept else None), f"new {p} engine in {dst}{'; the old one is in ' + old if kept else ''}. Images built from now on use it: build one before you build more")


@command('publish', 'care', 'put a branch on the public main: archive tag first, checks, no force', arg('repo', metavar='REPO', help='the git checkout'), arg('--ref', default='HEAD', help='branch or commit to publish (default: HEAD)'),
         arg('--remote', help='default: the one that is IRIT-able'), arg('--onto', default='main', metavar='BRANCH'), arg('--merge', action='store_true', help='make a merge commit when the branch is behind main'),
         arg('--blind-names', action='append', default=[], metavar='DIR', help='another folder with blind scenarios'), changes=True, anywhere=True, confirm=lambda a: f'Publish {a.ref} of {a.repo} to {a.onto}: it will be public.')
def publish_(ctx, a):
    """Saves the old main as archive/<date>-<commit> on the remote, then pushes without force. Refused when any new commit holds a file that must stay
private, a binary or archive, the name or text of a blind scenario, a secret, or credits an AI tool. It needs the names of the blind scenarios
of both sides (exit 6 without them): --blind-names adds a folder. For the toolkit it also compares its texts with the scenarios' questions.
Run it where git may push. Test the branch first (bf test)."""
    ctx.cfg.blind_names += [os.path.abspath(os.path.expanduser(d)) for d in a.blind_names]
    try:
        plan = publish.prepare(ctx.cfg, os.path.abspath(os.path.expanduser(a.repo)), a.ref, a.remote, a.onto, a.merge)
    except BfError as e:
        e.data = dict(plan=e.plan) if getattr(e, 'plan', None) else {}
        raise
    t = [f"{plan['url']} {plan['branch']}: {plan['old'][:7]} -> {plan['new'][:7]}, {plan['commits']} commit(s){', with a merge commit' if plan['merged'] else ''}",
         f"the old {plan['branch']} is kept as tag {plan['tag']}{' (already there)' if plan['tagExists'] else ''}", f"checked against {plan['blindNamesChecked']['windows']} Windows and {plan['blindNamesChecked']['linux']} Linux blind names; no problem found"]
    if plan.get('lookAlikes'):
        t.append(plan['lookAlikes'])
    t += [f'look at: {w}' for w in plan['warnings'][:20]]
    if a.dry_run:
        return Result(dict(dryRun=True, plan=plan), '\n'.join(t + ['dry run: nothing was pushed']))
    if not a.json:
        print('\n'.join(t))
    ctx.confirm(question(a))
    publish.execute(plan)
    return Result(dict(plan=plan, published=True), 'published')


@command('test', 'care', 'the tests of this repository (tests/run-tests.sh)', arg('--only', metavar='PART[,PART]'), arg('--list', action='store_true', help='the parts'), arg('--on', metavar='USER@HOST', help='on another machine over ssh'), WAIT, anywhere=True)
def test(ctx, a):
    """Runs as a job, like every long step. Without --only it takes long: the container tests build whole images."""
    root = os.path.dirname(os.path.dirname(ctx.cfg.code_dir))
    argv = ['bash', 'tests/run-tests.sh'] + (['--list'] if a.list else []) + (['--only', a.only] if a.only else []) + (['--linux', a.on] if a.on else [])
    if a.list or not hasattr(os, 'fork'):                           # Windows has no detached jobs
        r = subprocess.run(argv, cwd=root, stdout=subprocess.PIPE if a.json else None, text=True, encoding='utf-8')
        return Result(dict(output=r.stdout) if a.json else {}, '', OK if r.returncode == 0 else FAILED)
    return step(ctx, 'test', [], argv, owner=False, cwd=root, wait=a.wait, about=a.only or 'all')


@command('backup', 'care', 'backups of the controllers: status, now, check (a test restore), restore', arg('action', nargs='?', default='status', choices=['status', 'now', 'check', 'restore']), arg('--to', metavar='DIR', help='restore: a new, empty folder'),
         arg('--version', metavar='STAMP', help='check, restore: which one; default: the newest'), arg('--host', help='check, restore: the name backup.json has for it, like windows or linux'), changes=lambda a: a.action in ('now', 'restore'),
         anywhere=lambda cfg, a: bool(cfg.backup))
def backup(ctx, a):
    """On the PC that makes them (backup.ps1). check restores the newest version into a temporary folder, verifies every file and removes it again.
On a controller only status works: when that PC last fetched a copy."""
    cfg = ctx.cfg
    if not cfg.backup:
        if a.action != 'status':
            raise BfError(USAGE, 'the backups are made on another machine', 'run this on the PC with backup.ps1, with "backup" set in bf.json')
        try:
            with open(os.path.expanduser('~/.bf-backup-last-success')) as h:
                at = h.read().strip()
        except OSError:
            raise BfError(CANNOT_CHECK, 'no backup has reported here yet') from None
        old = time.time() - (epoch(at) or 0) > 3 * 3600
        return Result(dict(lastSuccess=at, stale=old), f"last good backup: {at}{'  STALE: more than 3 hours ago' if old else ''}", FAILED if old else OK)
    ps1 = os.path.join(cfg.backup, 'backup.ps1')
    if not os.path.exists(ps1):
        raise BfError(NOT_FOUND, f'no {ps1}')
    argv, tmp = [shutil.which('pwsh') or 'powershell.exe', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ps1, '-Quiet'], None
    if a.action == 'status':
        argv += ['-Status']
    elif a.action in ('check', 'restore'):
        if a.action == 'restore' and not a.to:
            raise BfError(USAGE, 'restore where? --to a new, empty folder')
        if a.action == 'restore' and os.path.isdir(a.to) and os.listdir(a.to):
            raise BfError(USAGE, f'{a.to} is not empty: a restore never writes over anything')
        if a.action == 'check':
            tmp = tempfile.mkdtemp(prefix='bf-restore-')
        argv += ['-Restore', tmp or os.path.abspath(a.to)] + (['-Version', a.version] if a.version else []) + (['-HostName', a.host] if a.host else [])
    try:
        if a.dry_run:
            return would_run(argv)
        rc, out, err = run(argv, timeout=3000)
    finally:
        if tmp:
            shutil.rmtree(tmp, onerror=lambda fn, p, _: (os.chmod(p, 0o700), fn(p)))          # git's own files are read-only
    return Result(dict(output=(out + err).strip()), (out + err).strip(), OK if rc == 0 else FAILED)


@command('dashboard', 'care', 'the pusher that feeds the web dashboard: status, preview, restart', arg('action', nargs='?', default='status', choices=['status', 'preview', 'restart']), changes=lambda a: a.action == 'restart')
def dashboard(ctx, a):
    """preview shows the data it would send, and sends nothing. restart restarts the service bf-push (on the controller that has it)."""
    if a.action == 'preview':
        rc, out, err = run(['pwsh', '-NoProfile', '-NonInteractive', '-File', os.path.join(ctx.cfg.pve_dir, 'push.ps1'), '-Once', '-DryRun', '-NoGuest'], timeout=300, env=pwsh_env(ctx.cfg))
        if rc:
            raise BfError(FAILED, 'push.ps1 failed: ' + ' '.join(err.split())[-300:])
        return Result(dict(text=out), out.rstrip())
    rc, out, _ = run(['systemctl', 'show', 'bf-push', '-p', 'LoadState,ActiveState,SubState,ActiveEnterTimestamp,NRestarts'])
    d = dict(x.split('=', 1) for x in out.splitlines() if '=' in x)
    if rc or d.get('LoadState') != 'loaded':
        raise BfError(NOT_FOUND, 'the service bf-push is not on this controller', 'it runs on the Windows controller')
    if a.action == 'restart':
        argv = ['sudo', '-n', 'systemctl', 'restart', 'bf-push']
        if a.dry_run:
            return would_run(argv)
        rc, _, err = run(argv)
        return Result(dict(restarted=rc == 0), 'restarted' if rc == 0 else err.strip(), OK if rc == 0 else FAILED)
    ok = d.get('ActiveState') == 'active'
    return Result(dict(service=d), f"bf-push is {d.get('ActiveState')} since {d.get('ActiveEnterTimestamp')}, {d.get('NRestarts')} restart(s)", OK if ok else FAILED)


@command('cluster', 'care', 'what the Proxmox token sees: nodes, storage, bridges, ISOs')
def cluster(ctx, a):
    rc, out, err = run(actions.ps(ctx.cfg, 'Get-PveInfo'), timeout=120, cwd=ctx.cfg.checkout, env=pwsh_env(ctx.cfg))
    if rc:
        raise BfError(CANNOT_CHECK, 'Get-PveInfo failed (bf doctor says what is missing)')
    return Result(dict(text=out), out.rstrip())


@command('note', 'care', 'add a line to the round log, or show its end', arg('text', nargs='*'), arg('--last', type=int, default=20, help='without a text: how many lines to show'), changes=lambda a: bool(a.text))
def note(ctx, a):
    """The round log is the file the operators keep: what was played, and why something was done."""
    f = ctx.cfg.round_log
    if not a.text:
        try:
            with open(f, encoding='utf-8', errors='replace') as h:
                lines = h.read().splitlines()[-a.last:]
        except OSError:
            raise BfError(NOT_FOUND, f'no {f}') from None
        return Result(dict(log=f, lines=lines), '\n'.join(lines))
    if not a.dry_run:
        actions.note(ctx.cfg, ctx.operator, ' '.join(a.text))
    return Result(dict(log=f, dryRun=a.dry_run), 'would add a line to ' + f if a.dry_run else 'noted')
