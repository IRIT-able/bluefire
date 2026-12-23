"""On a machine that is not a controller (Grok's VM, a PC): pass a command on to the controller of its side over ssh.

The controllers check every rule themselves; this only finds the right one, sends files along, and adds up answers for both sides.
"""
import json
import shlex
import subprocess
import sys

from . import lab
from .core import BfError, CANNOT_CHECK, LOCKED, USAGE, run

BOTH = ('status', 'scenarios', 'results', 'misses', 'jobs', 'limits', 'doctor', 'versions', 'history', 'agent', 'watchdog', 'owner')   # may ask both sides, when they only read


def pick(cfg, a):
    """Which side(s) a command is for: --side, or the name of the VM, scenario, round or job it is about."""
    if a.side:
        if a.side not in cfg.remotes:
            raise BfError(USAGE, f'no {a.side} controller in {cfg.path}', 'add it under "remotes"')
        return [a.side]
    for v in [getattr(a, k, None) for k in ('vm', 'scenario', 'round', 'job', 'names')]:
        s = lab.side_of(v[0] if isinstance(v, list) and v else v if isinstance(v, str) else '')
        if s:
            if s not in cfg.remotes:
                raise BfError(USAGE, f'no {s} controller in {cfg.path}', 'add it under "remotes"')
            return [s]
    if a.changes is False and a.command in BOTH:
        return sorted(cfg.remotes, reverse=True)
    raise BfError(USAGE, 'which side?', 'add --side windows or --side linux')


def crew_allows(cfg, operator):
    """On the grok-crew machine: Grok may change something only while `crew owner` says grok."""
    if operator != 'grok':
        return
    rc, _, err = run([cfg.crew, 'owner', '--is', 'grok'], timeout=15)
    if rc == 1:
        raise BfError(LOCKED, 'crew says that Claude owns the pipeline', 'a person changes that: bf takeover --reason "..."', 'owner')
    if rc:
        raise BfError(CANNOT_CHECK, f'cannot ask crew who owns the pipeline: {err.strip()[:120]}', rule='owner')


def ssh(cfg, side):
    host = (cfg.remotes[side] or {}).get('ssh')
    if not host or host.startswith('-'):
        raise BfError(USAGE, f'{cfg.path}: remotes.{side}.ssh is missing')
    return ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=4', host]


def call(cfg, side, argv, data=None, capture=False):
    """Runs bf on a controller. -> (exit code, output or None)"""
    cmd = ssh(cfg, side) + [f'{cfg.remote_bf} {shlex.join(argv)}']
    tries = 5 if argv[0] in ('wait', 'logs') else 1                 # a dropped connection only ends the look, not the job
    for i in range(tries):
        try:
            r = subprocess.run(cmd, input=data, stdin=None if data is not None else subprocess.DEVNULL, stdout=subprocess.PIPE if capture else None)
        except FileNotFoundError:
            raise BfError(CANNOT_CHECK, 'ssh is not installed here') from None
        if r.returncode != 255 or i == tries - 1:
            break
    if r.returncode == 255:
        raise BfError(CANNOT_CHECK, f'the {side} controller does not answer over ssh', 'a job that was already running goes on without the connection')
    if r.returncode == 127:
        raise BfError(CANNOT_CHECK, f'bf is not installed on the {side} controller ({cfg.remote_bf})')
    return r.returncode, r.stdout.decode('utf-8', 'replace') if capture else None


def forward(cfg, a, argv, data=None):
    sides = pick(cfg, a)
    if a.changes and not a.dry_run:
        crew_allows(cfg, a.operator)
    if len(sides) == 1:
        return call(cfg, sides[0], argv, data)[0]
    out, worst = {}, 0
    for s in sides:
        try:
            if a.json:
                code, text = call(cfg, s, argv, capture=True)
                try:
                    out[s] = json.loads(text)
                except ValueError:
                    out[s] = dict(ok=False, code=code, error=dict(kind='failed', message='no readable answer'))
            else:
                print(f'== {s}', flush=True)
                code = call(cfg, s, argv)[0]
        except BfError as e:
            code = e.code
            out[s] = dict(ok=False, code=code, error=e.as_dict())
            if not a.json:
                print(e.message)
        worst = max(worst, code)
        if not a.json:
            print(flush=True)
    if a.json:
        json.dump(dict(ok=worst == 0, code=worst, command=a.command, sides=out), sys.stdout, indent=1, ensure_ascii=False)
        print()
    return worst
