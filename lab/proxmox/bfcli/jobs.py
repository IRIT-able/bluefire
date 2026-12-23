"""Every step runs as a job: its own session, log and record, so it survives a dropped connection and anybody can wait for it.

state/jobs/<id>/job.json   what it is, who started it, its process, how it ended
state/jobs/<id>/log        its output, as far as a player may see it
state/jobs/<id>/private    lines withheld from the log (mode 600; `bf logs <job> --raw` after the score)
"""
import json
import os
import re
import signal
import subprocess
import sys
import time

from . import blind
from .core import BfError, CANNOT_CHECK, FAILED, NOT_FOUND, OK, append_line, credentials, epoch, file_lock, halfway, read_json, utc, write_atomic

DONE = ('done', 'failed', 'void', 'cancelled', 'timeout', 'lost')


# ---------------------------------------------------------------- processes
def processes():
    """This machine's processes: pid -> dict(pid, ppid, comm, argv, cmd, start). Empty where there is no /proc."""
    out = {}
    try:
        with open('/proc/stat') as h:
            boot = next(int(x.split()[1]) for x in h if x.startswith('btime'))
        tick = os.sysconf('SC_CLK_TCK')
    except (OSError, StopIteration, AttributeError):
        return out
    for d in os.listdir('/proc'):
        if not d.isdigit():
            continue
        try:
            with open(f'/proc/{d}/stat') as h:
                s = h.read()
            with open(f'/proc/{d}/cmdline', 'rb') as h:
                argv = h.read().rstrip(b'\0').decode('utf-8', 'replace').split('\0')
        except OSError:
            continue
        f = s[s.rindex(')') + 2:].split()
        if f[0] != 'Z':
            out[int(d)] = dict(pid=int(d), ppid=int(f[1]), comm=s[s.index('(') + 1:s.rindex(')')], argv=argv, cmd=' '.join(argv).strip(), ticks=int(f[19]), start=boot + int(f[19]) / tick)
    return out


def above(procs, pid):
    seen = []
    while pid in procs and pid not in seen:
        seen.append(pid)
        pid = procs[pid]['ppid']
    return seen


def alive(job, procs):
    p = procs.get(job.get('pid'))
    return bool(p) and p['ticks'] == job.get('ticks')


# Only looking, or a test: a question of bf build-log or bf engine, the dashboard's pusher, somebody's live screen.
LIBRARIES = ('pve.ps1', 'pvel.ps1')
LOOKERS = ('push.ps1', 'watch.ps1', 'snapshot.ps1')
SCRIPT = r"""("[^"\n]*?\.ps1"|'[^'\n]*?\.ps1'|[^\s'"`;|&(){}=,]+\.ps1)(?![\w.-])"""
DEEPER = re.compile(r"(?:^|[\s;(])(?:\.|&|-File)\s+\(?\s*(?:Join-Path\s+\S+\s+)?" + SCRIPT, re.M | re.I)


def find_script(name, dirs):
    """The file a PowerShell command line means, or None. ~ and $HOME are this account's; anything else with a $ is not guessed."""
    f = re.sub(r'^(?:~|\$HOME|\$\{HOME\}|\$env:HOME|\$\{env:HOME\})(?=/)', lambda _: os.path.expanduser('~'), name.strip('\'"').replace('\\', '/'), flags=re.I)
    f = re.sub(r'^\$PSScriptRoot/', '', f, flags=re.I)
    return next((x for x in (os.path.normpath(os.path.join(d, f)) for d in dirs if d or os.path.isabs(f)) if os.path.isfile(x)), None)


def what_it_runs(p):
    """-> (everything readable about what a pwsh process does: its command line and the scripts it runs, can some of it not be read,
    is it one that only looks). A script is looked up from the process's own folder, as PowerShell does."""
    args = p['argv'][1:]
    text, opts = ' '.join(args), [a.lower() for a in args if a.startswith('-')]
    if "'bf-look'" in text:
        return text, False, True
    first = None if any(re.fullmatch(r'-c\w*', o) for o in opts[:6]) else next((a for a in args if a.lower().endswith('.ps1') and not a.startswith('-')), None)
    hidden = any(re.fullmatch(r'-e|-ec|-en\w*', o) for o in opts) or '-' in args or not (first or any(re.fullmatch(r'-c\w*|-f\w*', o) for o in opts))
    try:
        cwd = os.readlink(f"/proc/{p['pid']}/cwd")
    except OSError:
        cwd = None
    dirs = [cwd] + [os.path.join(cwd or '/', os.path.expanduser(d.strip('\'"').replace('$HOME', '~'))) for d in re.findall(r'(?:^|[;\s])(?:cd|sl|chdir|pushd|Set-Location)\s+([^\s;]+)', text, re.I)]
    todo, seen = [(first, dirs)] if first else [(m, dirs) for m in re.findall(SCRIPT, text)], set()
    if first and os.path.basename(first) in LOOKERS:
        return text, False, True
    while todo:
        name, where = todo.pop()
        if re.split(r'[\\/]', name.strip('\'"'))[-1] in LIBRARIES + LOOKERS:
            continue
        f = find_script(name, where)
        if f in seen:
            continue
        seen.add(f)
        try:
            if f is None or os.path.getsize(f) > 262144 or len(seen) > 20:
                raise OSError
            with open(f, encoding='utf-8', errors='replace') as h:
                more = h.read()
        except OSError:
            hidden = True
            continue
        if first and name == first and re.search(r'/tests/[^/]+$', f):              # the pipeline's own tests play made-up rounds
            return text, False, True
        text += '\n' + more
        todo += [(m, [os.path.dirname(f), *where]) for m in DEEPER.findall(more)]
    return text, hidden, False


def foreign_steps(store, vm_names, scenarios, procs=None):
    """Pipeline steps that bf did not start (an agent's own pwsh commands): [{pid, start, vms, scenarios, template, unknown}].
    unknown: a PowerShell whose work cannot be read and that names no VM. It may be anything, so no step starts beside it."""
    procs = processes() if procs is None else procs
    ours = {j['pid'] for j in store.active(procs)}
    out = []
    for p in procs.values():
        if p['comm'] != 'pwsh' or ours & set(above(procs, p['pid'])):
            continue
        text, hidden, looks = what_it_runs(p)
        if looks:
            continue
        vms = [n for n in vm_names if re.search(r'(?<![\w-])' + re.escape(n) + r'(?![\w-])', text)]
        sc = [n for n in scenarios if re.search(r'(?<![\w-])' + re.escape(n) + r'(?![\w-])', text)]
        tpl = re.findall(r'(?:New|Complete)-Pve(?:Linux)?Template\s+[\'"]?(\w+)', text)
        if vms or sc or tpl or hidden or re.search(r'(New|Start|Invoke|Complete|Resume)-Pve', text):
            out.append(dict(pid=p['pid'], start=p['start'], vms=vms, scenarios=sc, template=tpl[0] if tpl else None, unknown=hidden and not (vms or sc or tpl)))
    return out


# ---------------------------------------------------------------- the store
class Store:
    def __init__(self, cfg):
        self.cfg, self.dir = cfg, os.path.join(cfg.state, 'jobs')

    def path(self, jid, name='job.json'):
        return os.path.join(self.dir, jid, name)

    def lock(self):
        return file_lock(os.path.join(self.cfg.state, 'side.lock'))

    def get(self, jid, procs=None):
        try:
            j = read_json(self.path(jid))
        except FileNotFoundError:
            raise BfError(NOT_FOUND, f'no job {jid}', 'bf jobs lists them') from None
        except (OSError, ValueError):
            raise BfError(CANNOT_CHECK, f'cannot read the record of job {jid}') from None
        if not isinstance(j, dict) or any(not isinstance(j.get(k), str) for k in ('id', 'kind', 'state', 'operator', 'created')):
            raise BfError(CANNOT_CHECK, f'the record of job {jid} is damaged', f'look at {self.path(jid)}')
        if j['state'] not in DONE:
            procs = processes() if procs is None else procs
            fresh = not j.get('pid') and time.time() - (epoch(j['created']) or 0) < 30
            if procs and not alive(j, procs) and not fresh:        # a reboot or a kill: nobody was left to write the end
                k = read_json(self.path(jid))                      # unless it ended between the two looks
                j = k if k['state'] in DONE else j | dict(state='lost', exit=FAILED, why='its process is gone without an end: a reboot, or it was killed')
        return j

    def all(self, procs=None):
        try:
            ids = [d for d in os.listdir(self.dir) if re.fullmatch(r'[a-z]\d+', d)]
        except OSError:
            return []
        procs = processes() if procs is None else procs
        out = []
        for i in sorted(ids, key=lambda x: int(x[1:])):
            try:
                out.append(self.get(i, procs))
            except BfError:
                pass
        return out

    def active(self, procs=None):
        return [j for j in self.all(procs) if j['state'] not in DONE]

    def find(self, what):
        """A job id, a VM name (its newest job) or 'last'."""
        if re.fullmatch(r'[a-z]\d+', what or ''):
            return self.get(what)
        js = [j for j in self.all() if what in (None, 'last') or what in (j.get('vm'), j.get('scenario'))]
        if not js:
            raise BfError(NOT_FOUND, f'no job for {what}' if what else 'no job yet', 'bf jobs lists them')
        return js[-1]

    def save(self, j):
        write_atomic(self.path(j['id']), json.dumps(j, indent=1) + '\n')

    def create(self, **job):
        """Registers a job. The caller holds lock(), so the checks and the registration are one step."""
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        n = max([int(d[1:]) for d in os.listdir(self.dir) if re.fullmatch(r'[a-z]\d+', d)] or [0]) + 1
        j = dict(id=(self.cfg.side or 'x')[0] + str(n), state='queued', created=utc(), pid=None, exit=None, result={}) | job
        os.makedirs(os.path.join(self.dir, j['id']), mode=0o700)
        self.save(j)
        return j

    def launch(self, j):
        """Starts the job's supervisor in its own session; returns when it has reported its process number."""
        me = os.path.join(self.cfg.code_dir, 'bf')
        env = dict(os.environ, BF_CONFIG=self.cfg.path)
        with open(self.path(j['id'], 'supervisor'), 'ab') as err:
            subprocess.run([sys.executable, me, '_supervise', j['id']], stdin=subprocess.DEVNULL, stdout=err, stderr=err, env=env, cwd=os.path.expanduser('~'))
        end = time.monotonic() + 15
        while time.monotonic() < end:
            j = self.get(j['id'])
            if j['state'] != 'queued':
                return j
            time.sleep(.05)
        raise BfError(FAILED, f"job {j['id']} did not start", f"see {self.path(j['id'], 'supervisor')}")

    def cancel(self, j):
        procs = processes()
        if j['state'] in DONE or not alive(j, procs):
            return j
        os.kill(j['pid'], signal.SIGTERM)
        for _ in range(100):
            try:
                j = self.get(j['id'])
            except BfError as e:
                raise halfway(e, f"job {j['id']} was told to stop") from None
            if j['state'] in DONE:
                return j
            time.sleep(.1)
        raise BfError(FAILED, f"job {j['id']} did not stop within 10 s")


# ---------------------------------------------------------------- the supervisor: runs detached, once per job
def daemonize():
    if os.fork():
        os._exit(0)
    os.setsid()
    if os.fork():                                                   # not a session leader: it can never get a terminal back
        os._exit(0)


def supervise(store, jid, finish):
    """Runs the job's command, keeps its log, and records how it ended. finish(job, exit code) -> (state, exit, result, why)."""
    daemonize()
    j = store.get(jid)
    me = processes().get(os.getpid(), {})
    j.update(pid=os.getpid(), ticks=me.get('ticks'), state='running', started=utc())
    store.save(j)
    child, stop = None, []

    def on_term(*_):
        stop.append('cancelled')
        kill(child)

    def on_time(*_):
        stop.append('timeout')
        kill(child)
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGALRM, on_time)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    log, private, code = store.path(jid, 'log'), store.path(jid, 'private'), 1
    try:
        env = {**os.environ, **credentials(), **(j.get('env') or {})}         # the credentials are never written into the job's record
        if j['kind'] == 'test':                                     # the tests make up their own Proxmox: they never get the real one
            env = {k: v for k, v in env.items() if not k.startswith('PVE_')}
        child = subprocess.Popen(j['argv'], cwd=j['cwd'], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, encoding='utf-8', errors='replace', start_new_session=True)
        signal.alarm(int(j['minutes'] * 60))
        withheld = 0
        for line in child.stdout:
            line = blind.ANSI.sub('', line).rstrip('\r\n')
            if j.get('blind'):
                shown, hidden = blind.build_line(line)
                if hidden:
                    withheld += 1
                    append_line(private, line)
                if shown is None:
                    continue
                line = shown
            append_line(log, line)
        code = child.wait()
        if withheld:
            append_line(log, f'bf: {withheld} line(s) withheld from this log, because a blind build can name what it plants')
    except OSError as e:
        append_line(log, f'bf: could not run {j["argv"][0]}: {e.strerror}')
        code = 127
    signal.alarm(0)
    try:
        state, ex, result, why = finish(j, code)
    except Exception as e:                                          # the step itself is over; say that its end could not be read
        state, ex, result, why = 'failed', FAILED, {}, f'the step ended (exit {code}), but its outcome could not be read: {type(e).__name__}: {e}'
    if stop and state != 'done':
        state, ex, why = stop[0], FAILED, {'cancelled': 'stopped with bf cancel', 'timeout': f"stopped after its limit of {j['minutes']} min"}[stop[0]]
    j = store.get(jid)
    j.update(state=state, exit=ex, result=result, why=why, ended=utc())
    append_line(log, f"bf: {j['kind']} {j.get('vm') or ''} {state}{': ' + why if why else ''}".replace('  ', ' '))
    store.save(j)
    return OK


def kill(child):
    if child and child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        for _ in range(50):
            if child.poll() is not None:
                return
            time.sleep(.1)
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


# ---------------------------------------------------------------- waiting and reading
def follow(store, jid, out=None, timeout_min=None, sleep=time.sleep):
    """Waits for the end. out: a function that gets each new log line. -> (job, ended in time)."""
    f, pos, end, pause = store.path(jid, 'log'), 0, timeout_min is not None and time.monotonic() + timeout_min * 60, .2
    while True:
        j = store.get(jid)                                          # before the log, so that the last lines are not missed
        if out:
            try:
                with open(f, encoding='utf-8', errors='replace') as h:
                    h.seek(pos)
                    text = h.read()
                    pos = h.tell()
                for x in text.splitlines():
                    out(x)
            except FileNotFoundError:
                pass
        if j['state'] in DONE:
            return j, True
        if end is not False and time.monotonic() >= end:
            return j, False
        sleep(pause)
        pause = min(pause * 1.5, 5)
