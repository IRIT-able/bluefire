"""The frame of every bf command, and how a step is started. The commands themselves are in look.py, play.py and care.py.

A command reads what it needs and returns a Result. A step that changes a VM starts only through step(), which checks the rules.
"""
import json
import os
import re
import shlex

from . import actions, blind, jobs, lab
from .core import BfError, CANNOT_CHECK, FAILED, OK, STILL_RUNNING, credentials, halfway, run
from .rules import check_untouched


class Result:
    def __init__(self, data=None, text='', code=OK):
        self.data, self.text, self.code = data or {}, text, code


class Command:
    def __init__(self, name, group, help_, run_, args, changes, anywhere, confirm, sends):
        self.name, self.group, self.help, self.run, self.args = name, group, help_, run_, args
        self.changes, self.anywhere, self.confirm, self.sends = changes, anywhere, confirm, sends
        self.long = (run_.__doc__ or help_).strip()


ALL = {}


def arg(*names, **kw):
    return names, kw


def command(name, group, help_, *args, changes=False, anywhere=False, confirm=None, sends=None):
    """changes: it changes something (True, or a function of the arguments that says so). anywhere: it runs on this machine, controller
    or not. confirm: the question to ask first. sends: the argument that names a local file to pass on to a controller."""
    def add(fn):
        ALL[name] = Command(name, group, help_, fn, args, changes, anywhere, confirm, sends)
        return fn
    return add


VM = arg('vm', metavar='VM', help='practice VM, as in bf status')
WAIT = arg('--wait', action='store_true', help='stay until it ends; its exit code is then the exit code of bf')
NOTE = arg('--note', default='', help='free text for the results row')


def question(a):
    return ALL[a.command].confirm(a)


# ---------------------------------------------------------------- starting a step
def step(ctx, kind, checks, argv, vm=None, vmid=None, env=None, wait=True, ask=None, before=None, owner=True, cwd=None, **extra):
    """Checks every rule, registers a job and starts it. checks: [(rule, function that raises)]. ask: a question that needs a yes.
    before: a function to run just before the start. With --dry-run it only says what the checks found and what would run."""
    a, cfg, free = ctx.a, ctx.cfg, []
    every = ([('owner', lambda: free.append(ctx.owner.check(ctx.operator)))] if owner else []) + list(checks)

    def look():
        for _, fn in every:
            fn()
    if a.dry_run:
        found = []
        for rule, fn in every:
            try:
                fn()
                found.append(dict(rule=rule, ok=True))
            except BfError as e:
                found.append(dict(rule=rule, ok=False, code=e.code, message=e.message, **({'hint': e.hint} if e.hint else {})))
        bad = next((c for c in found if not c['ok']), None)
        text = [f"{'ok ' if c['ok'] else 'NO '} {c['rule']}{'' if c['ok'] else ': ' + c['message']}" for c in found]
        text += ['would run: ' + shlex.join(argv), 'dry run: nothing was changed']
        return Result(dict(dryRun=True, kind=kind, vm=vm, checks=found, wouldRun=argv, **{k: v for k, v in extra.items() if k in ('scenario', 'seed', 'needGb')}),
                      '\n'.join(text), bad['code'] if bad else OK)
    if ask:                                                         # a rule that refuses comes before the question
        look()
        ctx.confirm(ask)
    with ctx.store.lock():
        ctx.look_again()                                            # fresh answers from Proxmox, now that nobody else can register a step
        free.clear()
        look()
        if owner and free[0]:
            ctx.owner.claim(ctx.operator, f'first command: {kind} {vm or ""}'.strip(), auto=True)
        if before:
            before()
        j = ctx.store.create(kind=kind, side=cfg.side, vm=vm, vmid=vmid, operator=ctx.operator, argv=argv, env=env or {}, cwd=cwd or cfg.checkout,
                             minutes=actions.MINUTES.get(kind, 30), **extra)
    ctx.note_start(j['id'])
    try:
        j = ctx.store.launch(j)
        if not wait:
            return Result(dict(job=job_view(j)), f"started job {j['id']}: {kind} {vm or extra.get('about') or ''}\n  bf wait {j['id']}      wait for its end\n  bf logs {j['id']} -f   watch it")
        return ended(*jobs.follow(ctx.store, j['id'], out=None if a.json else lambda x: print(x, flush=True)))
    except BfError as e:
        raise halfway(e, f"job {j['id']} was started") from None


def ended(j, in_time=True):
    if not in_time:
        return Result(dict(job=job_view(j)), f"job {j['id']} is still running", STILL_RUNNING)
    text = f"job {j['id']}: {j['state']}{': ' + j['why'] if j.get('why') else ''}" + (f"\n{json.dumps(j['result'], ensure_ascii=False)}" if j['result'] else '')
    return Result(dict(job=job_view(j)), text, FAILED if j['exit'] is None else j['exit'])


def job_view(j):
    return {k: j.get(k) for k in ('id', 'kind', 'vm', 'vmid', 'scenario', 'seed', 'about', 'operator', 'state', 'exit', 'why', 'created', 'started', 'ended', 'result')
            if j.get(k) not in (None, '', {})}


def vm_step(ctx, kind, vm, checks=(), body=None, needs_live=True, toolkit=None, env=None, **kw):
    """A step on one recorded VM: not off limits, nothing else works on it, and Proxmox has this very VM under that number."""
    rec = lab.need_record(ctx.cfg, vm)
    every = [('protected', lambda: check_untouched(rec['vmid'])), ('one-step', lambda: ctx.lab.check_idle(vm))]
    if needs_live:
        every.append(('pools', lambda: ctx.lab.check_match(rec)))
    argv = actions.ps(ctx.cfg, actions.body(ctx.cfg, kind, vm, rec['vmid'], **(body or {})))
    return step(ctx, kind, every + list(checks), argv, vm=vm, vmid=rec['vmid'], scenario=rec['scenario'], env=actions.ps_env(ctx.cfg, env, toolkit), **kw)


def pwsh_env(cfg, extra=None):
    return {**os.environ, **credentials(), **actions.ps_env(cfg, extra)}


def look_inside(ctx, kind, vm, env=None, **body):
    """A short read-only question to a VM, answered as JSON. Not a job. What the VM says besides the answer is not repeated."""
    cfg = ctx.cfg
    rec = lab.need_record(cfg, vm)
    ctx.lab.check_match(rec)
    argv = actions.ps(cfg, actions.LOOK + actions.body(cfg, kind, vm, rec['vmid'], **body))
    rc, out, err = run(argv, timeout=300, cwd=cfg.checkout, env=pwsh_env(cfg, env))
    m = re.search(r'(?m)^BF-JSON (\{.*\})\s*$', out)
    if rc or not m:
        why = blind.HOST_ERROR.search(blind.ANSI.sub('', err + out))
        raise BfError(CANNOT_CHECK, f'{vm} gave no answer' + (f': {why.group(0)}' if why else f' (exit {rc})'))
    return json.loads(m.group(1))


from . import care, look, play  # noqa: E402,F401  each of them registers its commands above
