"""The command line: arguments, checks before a step, output as text or JSON. The commands themselves are in commands.py."""
import argparse
import json
import os
import re
import shlex
import signal
import sys

from . import commands, jobs, remote
from .core import BfError, CANNOT_CHECK, Config, EXIT_CODES, FAILED, OK, REFUSED, USAGE, append_line, utc
from .owner import Ownership, whoami
from .requests import Request

GROUPS = (
    ('look', 'Look'), ('round', 'Play a round, in this order'), ('after', 'After the score'), ('vm', 'VMs'), ('jobs', 'Jobs'),
    ('who', 'Who drives'), ('care', 'Upkeep'))


class Parser(argparse.ArgumentParser):
    def __init__(self, *a, **kw):
        super().__init__(*a, **{'allow_abbrev': False, **kw})       # a shortened option would mean something else once there is a new one

    def error(self, message):
        raise BfError(USAGE, message, f'see: {self.prog} --help')


def build_parser():
    common = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    g = common.add_argument_group('for every command')
    g.add_argument('--json', action='store_true', help='one JSON object instead of text')
    g.add_argument('--side', choices=['windows', 'linux'], help='which side; not needed on a controller, nor when a VM or scenario name says it')
    g.add_argument('--as', dest='operator_name', metavar='NAME', help='who you are (or BF_OPERATOR); default: the AI agent or the login this runs under')
    change = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    g = change.add_argument_group('for commands that change something')
    g.add_argument('--dry-run', action='store_true', help='check every rule, show what would run, change nothing')
    g.add_argument('--yes', action='store_true', help='do not ask; needed for steps that cannot be undone when nobody is at a terminal')
    g.add_argument('--request', help=argparse.SUPPRESS)             # added by bf itself when it passes a command on over ssh

    lines = ['Run every action of the Bluefire practice pipeline. Each command has its own --help.', '']
    for key, title in GROUPS:
        lines.append(f'{title}:')
        lines += [f'  {c.name:<13} {c.help}' for c in commands.ALL.values() if c.group == key]
        lines.append('')
    lines += ['Exit codes:'] + [f'  {k}  {v}' for k, v in EXIT_CODES.items()]
    p = Parser(prog='bf', formatter_class=argparse.RawDescriptionHelpFormatter, description='\n'.join(lines), usage='bf <command> [arguments] [--json] [--dry-run]', parents=[common], add_help=True)
    sub = p.add_subparsers(dest='command', metavar='<command>', parser_class=Parser)
    for c in commands.ALL.values():
        s = sub.add_parser(c.name, description=c.long, formatter_class=argparse.RawDescriptionHelpFormatter, parents=[common, change] if c.changes else [common])
        for args, kw in c.args:
            s.add_argument(*args, **kw)
    return p


class Context:
    """What a command gets: settings, jobs, who holds the side, and one look at the side."""
    def __init__(self, cfg, a):
        self.cfg, self.a, self.operator = cfg, a, a.operator
        self.store = jobs.Store(cfg)
        self.owner = Ownership(cfg, self.store)
        self._lab, self.request, self.started = None, None, []

    def note_start(self, jid):
        self.started.append(jid)
        if self.request:
            self.request.started(jid)

    @property
    def lab(self):
        if self._lab is None:
            from .actions import Lab
            self._lab = Lab(self.cfg, self.store)
        return self._lab

    def lab_check(self, name, *args):
        """A check of Lab, made with fresh answers at the moment it runs."""
        return lambda: getattr(self.lab, name)(*args)

    def look_again(self):
        self._lab = None

    def confirm(self, question):
        """Asks at a terminal; elsewhere --yes is needed. Never waits for an answer nobody can give."""
        if self.a.yes or self.a.dry_run:
            return
        if not self.a.json and sys.stdin.isatty() and sys.stderr.isatty():
            print(question + ' Type yes: ', end='', file=sys.stderr, flush=True)
            if sys.stdin.readline().strip().lower() == 'yes':
                return
            raise BfError(USAGE, 'not confirmed: nothing was changed')
        raise BfError(USAGE, question, 'this cannot be undone or stops somebody: add --yes to confirm')


def strip_options(argv, names):
    """argv without these options and their values. What follows `--` is text, not options."""
    out, skip = [], False
    for i, x in enumerate(argv):
        if x == '--' and not skip:
            return out + argv[i:]
        if skip:
            skip = False
        elif x in names:
            skip = True
        elif not any(x.startswith(n + '=') for n in names):
            out.append(x)
    return out


def forward(cfg, a, argv):
    """This machine is not a controller: pass the command on, with any file it names."""
    c = commands.ALL[a.command]
    argv, data = strip_options(argv, ('--side', '--as')), None
    f = getattr(a, c.sends, None) if c.sends else None
    if f and f != '-':
        try:
            with open(f, 'rb') as h:
                data = h.read()
        except OSError as e:
            raise BfError(5, f'cannot read {f}: {e.strerror}')
        argv = with_stdin(argv, c, f)
        if a.command == 'scenarios' and not a.name:
            argv = remote.with_options(argv, '--name', re.sub(r'\.yaml$', '', os.path.basename(f)))
    elif f == '-':
        data = sys.stdin.buffer.read()
    if a.changes and c.confirm and not a.yes and not a.dry_run:
        if not a.json and sys.stdin.isatty() and data is None:       # the controller has no terminal to ask at
            Context(cfg, a).confirm(c.confirm(a))
            argv = remote.with_options(argv, '--yes')
    here = None
    if a.command == 'jobs' and jobs.Store(cfg).all():                # tests started on this machine
        here = c.run(Context(cfg, a), a)
    return remote.forward(cfg, a, remote.with_options(argv, '--as', a.operator), data, here)


def with_stdin(argv, c, f):
    """argv with the file that this command reads replaced by -. Another argument can have the same text (a note), so the parser says which it is."""
    mark, p = '/the file bf sends', build_parser()
    for i, x in enumerate(argv):
        if x == f or x.startswith('--') and x.endswith('=' + f):
            head = argv[i][:len(x) - len(f)]
            try:
                if getattr(p.parse_args([*argv[:i], head + mark, *argv[i + 1:]]), c.sends, None) == mark:
                    return [*argv[:i], head + '-', *argv[i + 1:]]
            except BfError:
                continue
    raise BfError(USAGE, f'cannot tell which argument names the file {f}')


def show(result, as_json, command, side):
    code = result.code
    if as_json:
        d = dict(ok=code == OK, code=code, command=command) | ({'side': side} if side else {}) | result.data
        print(json.dumps(d, indent=1, ensure_ascii=False, default=str))
    elif result.text:
        print(result.text)
    return code


def fail(e, as_json, command):
    if as_json:
        d = dict(ok=False, code=e.code, command=command, error=e.as_dict())
        if getattr(e, 'data', None):
            d |= e.data
        print(json.dumps(d, indent=1, ensure_ascii=False, default=str))
    else:
        word = {REFUSED: 'refused', 4: 'not now', CANNOT_CHECK: 'cannot check', USAGE: 'usage'}.get(e.code, 'failed')
        print(f'bf: {word}: {e.message}' + (f'\n    {e.hint}' if e.hint else ''), file=sys.stderr)
    return e.code


def keep_code(code):
    return code


def answer_again(ctx, a, first):
    """The answer of a request that was here before. Nothing runs again."""
    if first:
        sys.stdout.write(first['out'])
        sys.stderr.write(first['err'])
        return first['code']
    js = ctx.request.rec.get('jobs') or []
    if len(js) != 1:
        raise BfError(FAILED, 'this command was interrupted before it could answer: unknown how far it came' + (f"; it started {', '.join(js)}" if js else ''), 'look at bf jobs and bf status')
    j, in_time = jobs.follow(ctx.store, js[0]) if getattr(a, 'wait', False) else (ctx.store.get(js[0]), True)
    r = commands.ended(j, in_time) if j['state'] in jobs.DONE else commands.Result(dict(job=commands.job_view(j)), f"job {j['id']} was started")
    return show(r, a.json, a.command, ctx.cfg.side)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, 'reconfigure'):
            s.reconfigure(encoding='utf-8', errors='replace')
    if argv[:1] == ['_supervise']:                                  # started by Store.launch, never by hand
        cfg = Config()
        from .actions import finish
        return jobs.supervise(jobs.Store(cfg), argv[1], lambda j, code: finish(cfg, j, code))
    as_json, command = '--json' in argv, next((x for x in strip_options(argv, ('--side', '--as', '--request')) if not x.startswith('-')), None)
    done = keep_code
    try:
        p = build_parser()
        if not argv or argv == ['help']:
            p.print_help()
            return OK
        a = p.parse_args(argv)
        if not a.command:
            raise BfError(USAGE, 'which command?', 'bf --help lists them')
        for k, v in dict(json=False, side=None, operator_name=None, dry_run=False, yes=False, request=None).items():
            if not hasattr(a, k):
                setattr(a, k, v)
        c = commands.ALL[a.command]
        a.changes = c.changes(a) if callable(c.changes) else bool(c.changes)
        cfg = Config()
        a.operator = whoami(a.operator_name, cfg)
        if not (c.anywhere(cfg, a) if callable(c.anywhere) else c.anywhere):
            if cfg.side is None:
                if not cfg.remotes:
                    raise BfError(USAGE, 'this machine is neither a controller nor knows one', f'create {cfg.path}: see "Install" in docs/BF-QUICKSTART.md')
                return forward(cfg, a, argv)
            if a.side and a.side != cfg.side:
                raise BfError(USAGE, f'this is the {cfg.side} controller', f'run it on the {a.side} controller, or on a machine that knows both')
        ctx = Context(cfg, a)
        code = None
        if a.request and a.changes and not a.dry_run:
            ctx.request = Request(cfg, a.request, a.operator + ' ' + shlex.join(strip_options(argv, ('--as', '--request'))))
            if not ctx.request.is_new():
                return answer_again(ctx, a, ctx.request.again())
            signal.signal(signal.SIGHUP, signal.SIG_IGN)             # it goes on without its connection, and its answer is kept
            done = ctx.request.end
        try:
            r = c.run(ctx, a)
            code = r.code
        except BfError as e:
            code = e.code
            raise
        finally:
            if a.changes and not a.dry_run and code is not None and c.name != 'wait':
                line = dict(at=utc(), operator=a.operator, command=shlex.join(strip_options(argv, ('--as', '--request'))), code=code)
                append_line(os.path.join(cfg.state, 'history.ndjson'), json.dumps(line, ensure_ascii=False))
        return done(show(r, a.json, a.command, cfg.side))
    except BfError as e:
        return done(fail(e, as_json, command))
    except BrokenPipeError:
        sys.stderr.close()
        return FAILED
    except KeyboardInterrupt:
        print('\nbf: stopped watching; a job that was started goes on (bf jobs)', file=sys.stderr)
        return 130
