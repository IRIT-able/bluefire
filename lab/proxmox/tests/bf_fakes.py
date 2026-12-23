"""A made-up controller for bf-command.py: a home folder, a Proxmox that only answers GET, and programs named pwsh, tmux, ssh and crew
that do what the real ones do to the files. Nothing outside the temporary folder is touched."""
import http.server
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BF = os.path.join(os.path.dirname(HERE), 'bf')
SECRET = 'plant-secret-backdoor-user'            # stands for everything a blind player must not see
COACH_PASS = 'coach-pass-7731'
POOL = dict(windows='colby-pool', linux='colby-linux')
TEMPLATES = dict(windows={'ws2022': 120, 'win11': 121}, linux={'debian12': 126, 'freebsd15': 122})
SCENARIOS = dict(windows=['winserver2022-demo-hard', 'windows11-sample-easy', 'windows11-other-medium'], linux=['debian12-demo-hard', 'freebsd15-sample-easy', 'debian12-other-medium'])

PWSH = r'''#!@PY@
import json, os, re, sys, time
W = os.environ['FAKE_WORLD']; P = os.path.join(W, 'checkout', 'lab', 'proxmox'); SECRET = '@SECRET@'
cmd = sys.argv[sys.argv.index('-Command') + 1] if '-Command' in sys.argv else ' '.join(sys.argv[1:])
with open(os.path.join(W, 'pwsh.log'), 'a') as h: h.write(json.dumps(dict(cmd=cmd, env={k: v for k, v in os.environ.items() if k.startswith(('BF_', 'BFL_'))}, creds=bool(os.environ.get('PVE_TOKEN_SECRET')))) + '\n')
def load(p): return json.load(open(p))
def save(p, d):
    json.dump(d, open(p + '.t', 'w')); os.replace(p + '.t', p)
def vms(): return load(os.path.join(W, 'proxmox.json'))
def set_vm(i, **k):
    d = vms(); d.setdefault(str(i), {}).update(k); save(os.path.join(W, 'proxmox.json'), d)
def rec(n): return load(os.path.join(P, 'vms', n + '.json'))
def set_rec(n, **k):
    f = os.path.join(P, 'vms', n + '.json'); d = load(f) if os.path.exists(f) else {}; d.update(k); save(f, d); return d
def now(): return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
def hold():
    end = time.time() + 30
    while os.path.exists(os.path.join(W, 'hold')) and time.time() < end: time.sleep(.05)
def flag(n): return os.path.exists(os.path.join(W, n))
def row(**k):
    with open(os.path.join(P, 'results.ndjson'), 'a') as h: h.write(json.dumps(dict(ts=now(), **k)) + '\n')
def die(t): print(t, flush=True); sys.exit(1)
if 'Import-PowerShellDataFile' in cmd and '-Pve' not in cmd: sys.exit(1 if 'BAD' in open(os.environ['BF_CONF']).read() else 0)
if "'bf-look'" in cmd:
    if 'BF_OUT' in cmd: open(os.environ['BF_OUT'], 'w').write('planted ' + SECRET); print('BF-JSON {}'); sys.exit(0)
    print(SECRET); print('BF-JSON ' + json.dumps(dict(running=True, failed=False, section='accounts') if 'fq' in cmd else dict(answers=not flag('engine-gone') and not flag('engine-hangs'), service='active' if not flag('engine-gone') else 'inactive', file=not flag('engine-gone')))); sys.exit(0)
side = 'linux' if 'pvel.ps1' in cmd else 'windows'
m = re.search(r"New-Pve(?:Linux)?PracticeVm '([\w-]+)' -Seed (\d+) -Name '([\w-]+)'", cmd)
if m:
    s, seed, n = m.groups(); i = max(map(int, vms())) + 1
    if flag('slow-clone'): hold()
    set_vm(i, name=n, pool=dict(windows='colby-pool', linux='colby-linux')[side], status='running', template=0, gb=40 if side == 'windows' else 25, snaps=[])
    set_rec(n, name=n, vmid=i, os=s.split('-')[0], scenario=s, seed=int(seed), status='building', phase='', created=now(), coachDebugPassphrase='%COACH_PASS%')
    print(f'{n} (VM {i}, seed {seed}) building...', flush=True); print('planting ' + SECRET, flush=True); hold()
    if flag('fail'): set_rec(n, status='failed', error='could not plant ' + SECRET); die(f'{n} FAILED: could not plant {SECRET}')
    set_vm(i, status='stopped', snaps=['practice']); set_rec(n, status='ready', buildMinutes=12); print(f"DONE: {n} ready (snapshot 'practice'). Key: later"); sys.exit(0)
m = re.search(r"(Start|Invoke|Complete)-Pve(?:Linux)?(Round|Run) '([\w-]+)'", cmd)
if m:
    what, n = m.group(1), m.group(3); v = rec(n)
    if what == 'Start':
        if v['status'] not in ('ready', 'played'): die(f"{n} is '{v['status']}', not ready")
        set_vm(v['vmid'], status='running'); set_rec(n, phase='reverting to practice and booting'); hold()
        if flag('fail-start'): die('the VM did not boot')
        d = os.path.join(P, 'rounds', n + '-' + time.strftime('%Y%m%d-%H%M%S')); os.makedirs(d, exist_ok=True)
        for f, t in (('readme.txt', 'the README'), ('report.txt', 'the forensics report'), ('audit.txt', 'the audit'), ('debug.html', SECRET), ('strange.txt', SECRET), ('audit-check.json', '{"complete": true, "run": 9, "expected": 9}')) + ((('recon.txt', 'the deep audit'), ('forensics-questions.txt', 'questions')) if side == 'linux' else ()):
            open(os.path.join(d, f), 'w').write(t)
        set_rec(n, status='playing', phase='waiting for the config', round=d); print('round started'); sys.exit(0)
    set_rec(n, phase={'Invoke': 'CP-Run (paste 2)', 'Complete': 'settling: 60 s'}[what]); hold(); d = v['round']
    if what == 'Invoke' and flag('interrupt'): set_rec(n, phase='settling'); die('connection lost')
    if flag('void'):
        row(name=n, scenario=v['scenario'], seed=v['seed'], void=True, voidReason='engine lost', max=None, score=None, misses=[], dir=d); set_rec(n, status='played', phase='VOID round, no score: engine lost'); die('VOID')
    open(os.path.join(d, 'score.json'), 'w').write(json.dumps(dict(miss=SECRET)))
    row(name=n, scenario=v['scenario'], seed=v['seed'], score=90, max=100, pct=90.0, misses=['missed ' + SECRET], missCount=1, heldOut=flag('heldout') or None, roundKind='first', scriptsCommit='abc1234', dir=d, note=os.environ.get('BF_NOTE'))
    set_rec(n, status='played', phase=''); print('score 90/100'); sys.exit(0)
m = re.search(r"Remove-PveVm '([\w-]+)'", cmd)
if m:
    v = rec(m.group(1)); d = vms(); d.pop(str(v['vmid']), None); save(os.path.join(W, 'proxmox.json'), d); os.unlink(os.path.join(P, 'vms', m.group(1) + '.json')); print('deleted'); sys.exit(0)
m = re.search(r"snapname = '([\w-]+)'", cmd)
if m: i = re.search(r'qemu/(\d+)/snapshot', cmd).group(1); set_vm(i, snaps=vms()[i]['snaps'] + [m.group(1)]); sys.exit(0)
m = re.search(r'qemu/(\d+)/snapshot/([\w-]+)/rollback', cmd)
if m: set_vm(m.group(1), status='stopped'); sys.exit(0)
m = re.search(r'qemu/(\d+)/status/start', cmd)
if m: set_vm(m.group(1), status='running'); sys.exit(0)
m = re.search(r'Stop-PveVm (\d+)', cmd)
if m: hold(); set_vm(m.group(1), status='stopped'); sys.exit(0)
m = re.search(r"\$v = Get-PveVm '([\w-]+)'; \$row", cmd)
if m:
    n = m.group(1); v = rec(n); row(name=n, scenario=v['scenario'], seed=v['seed'], void=True, voidReason=os.environ['BF_NOTE'], voidAt='by hand', max=None, score=None, misses=[], dir=os.environ['BF_DIR'])
    set_rec(n, status='played', phase='VOID round, no score: ended by hand (reason in results.ndjson)'); sys.exit(0)
if '-PveTemplate' in cmd or '-PveLinuxTemplate' in cmd: hold()
if re.search(r'BF_SCRIPT|AnswerKey|overlay|StudentJob|Get-PveInfo|HeldOut|Template', cmd): print('ok'); sys.exit(0)
die('fake pwsh does not know: ' + cmd)
'''


class Proxmox(http.server.BaseHTTPRequestHandler):
    """Answers GET from proxmox.json. Anything else is counted: bf itself must never send it."""
    def do_GET(self):
        w = self.server.world
        if w.proxmox_down:
            return self.reply(500, None)
        vms = {int(k): v for k, v in w.vms().items()}
        m = re.search(r'/qemu/(\d+)/(config|snapshot)$', self.path)
        if self.path.startswith('/api2/json/cluster/resources'):
            return self.reply(200, [dict(type='qemu', vmid=i, name=v['name'], pool=v['pool'], status=v['status'], template=v['template'], maxdisk=int(v['gb'] * 2**30)) for i, v in vms.items() if not v.get('hidden')])
        v = vms.get(int(m.group(1))) if m else None
        if not v:
            return self.reply(500, None, 'Configuration file does not exist')
        if m.group(2) == 'config':
            return self.reply(200, dict(name=v.get('configName', v['name']), **({'template': 1} if v['template'] else {})))
        self.reply(200, [dict(name=n, snaptime=1700000000) for n in v.get('snaps', [])] + [dict(name='current')])

    def other(self):
        self.server.world.writes.append(f'{self.command} {self.path}')
        self.reply(500, None)
    do_POST = do_PUT = do_DELETE = other

    def reply(self, code, data, why=None):
        self.send_response(code, why)
        self.end_headers()
        self.wfile.write(json.dumps(dict(data=data)).encode())

    def log_message(self, *a):
        pass


class World:
    def __init__(self, side='windows'):
        self.side, self.dir = side, tempfile.mkdtemp(prefix='bf-world-')
        self.pve_dir = self.path('checkout', 'lab', 'proxmox')
        self.proxmox_down, self.writes, self.agent, self.others = False, [], None, []
        for d in ('bin', 'home', 'checkout/scenarios', 'checkout/lab/proxmox/vms', 'checkout/lab/proxmox/rounds', 'blind/scenarios', 'blind/dist/linux', 'toolkit/windows', 'watchdog', 'state', 'home/.local/state'):
            os.makedirs(self.path(d))
        os.symlink('../../../state', self.path('home/.local/state/bf'))      # the one state folder a controller may have
        self.write('checkout/scenarios/' + ('windows11-public-easy' if side == 'windows' else 'debian12-public-easy') + '.yaml', 'public')
        for s in SCENARIOS[side]:
            self.write(f'blind/scenarios/{s}.yaml', f'users: [{SECRET}]\n')
        self.write('checkout/lab/practice-vms.json', '{}')
        self.write('checkout/lab/proxmox/pve.ps1', 'function Set-PveHeldOut {}')
        self.write('checkout/lab/proxmox/pvel.ps1', '')
        self.set_pve()
        self.write('blind/dist/linux/bluefire', '#!/bin/sh\necho "checks: ' + SECRET + '"\ngrep -q INVALID "$2" 2>/dev/null && exit 1\nexit 0\n', 0o755)
        self.write('toolkit/windows/a.ps1', '')
        self.write('toolkit/config.conf.example', 'ADMINS=""\n')
        self.write('toolkit/windows/cp-config.example.psd1', '@{}\n')
        self.write('toolkit/docs/config-from-readme-linux.md', 'the guide\n')
        t = {str(i): dict(name='tpl-' + k, pool=POOL[side], status='stopped', template=1, gb=40 if k == 'win11' else 32 if side == 'windows' else 25, snaps=[]) for k, i in TEMPLATES[side].items()}
        self.write('proxmox.json', json.dumps(t))
        self.program('pwsh', PWSH.replace('@SECRET@', SECRET).replace('%COACH_PASS%', COACH_PASS))
        self.program('tmux', '#!/bin/sh\nif [ -f "$FAKE_WORLD/pane" ]; then cat "$FAKE_WORLD/pane"; else echo "no server running on /tmp/x" >&2; exit 1; fi\n')
        for n in ('status', 'stop-agent', 'start-agent', 'hold-slots'):
            self.program(n, f'#!/bin/sh\necho "{n} $*" >> "$FAKE_WORLD/watchdog.log"\necho "{n}: ok"\n' + {
                'stop-agent': 'printf \'{"agent": true, "by": "test", "at": "now", "why": "%s"}\' "$1" > "$FAKE_WORLD/watchdog/PAUSE"; rm -f "$FAKE_WORLD/pane"\n',
                'start-agent': 'rm -f "$FAKE_WORLD/watchdog/PAUSE"\n'}.get(n, ''), 'watchdog')
        self.write('watchdog/status.json', json.dumps(dict(beat=time.time(), mode='live', open=[])))
        self.http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Proxmox)
        self.http.world = self
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.config(side=side, checkout=self.path('checkout'), blind=self.path('blind'), toolkit=self.path('toolkit'), watchdog=self.path('watchdog'), roundLog=self.path('round-log.md'),
                    crew=self.path('bin/crew'), state=self.path('state'))
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(('BF_', 'BFL_', 'PVE_', 'SSH_', 'GROK', 'CLAUDE'))}
        self.env.update(HOME=self.path('home'), PATH=self.path('bin') + os.pathsep + os.environ['PATH'], FAKE_WORLD=self.dir, BF_CONFIG=self.path('bf.json'),
                        PVE_HOST=f'http://127.0.0.1:{self.http.server_port}', PVE_TOKEN_ID='test', PVE_TOKEN_SECRET='not-a-real-token')

    def path(self, *p):
        return os.path.join(self.dir, *p)

    def write(self, p, text, mode=0o644):
        os.makedirs(os.path.dirname(self.path(p)), exist_ok=True)
        with open(self.path(p), 'w', encoding='utf-8') as h:
            h.write(text)
        os.chmod(self.path(p), mode)
        return self.path(p)

    def read(self, p):
        try:
            with open(self.path(p), encoding='utf-8') as h:
                return h.read()
        except FileNotFoundError:
            return ''

    def program(self, name, text, folder='bin'):
        self.write(f'{folder}/{name}', text.replace('@PY@', sys.executable), 0o755)

    def config(self, **k):
        self.write('bf.json', json.dumps(k))

    def set_pve(self, **k):
        self.write('checkout/lab/proxmox/pve.json', json.dumps(dict(node='n1', pool=POOL[self.side], templates=TEMPLATES[self.side], diskLimitGB=600, runningLimit=3) | k))

    def vms(self):
        for _ in range(20):
            try:
                return json.loads(self.read('proxmox.json'))
            except ValueError:
                time.sleep(.02)

    def set_vm(self, i, **k):
        d = self.vms()
        d.setdefault(str(i), {}).update(k)
        self.write('proxmox.json', json.dumps(d))

    def add(self, name, vmid, status='ready', power='stopped', scenario=None, gb=None, phase='', template=0, scored=False, void=False, held=False, **live):
        """A practice VM: in Proxmox, on record, and with a finished round when scored or void."""
        scenario = scenario or SCENARIOS[self.side][0]
        self.set_vm(vmid, **dict(name=name, pool=POOL[self.side], status=power, template=template, gb=gb if gb is not None else 32, snaps=['practice']) | live)
        d = ''
        if scored or void or status == 'playing':
            status = 'played' if scored or void else status
            d = self.path('checkout/lab/proxmox/rounds', f'{name}-20260101-101010')
            for f in ('readme.txt', 'report.txt', 'debug.html') + (('score.json',) if scored else ()):
                self.write(os.path.join(d, f), SECRET if f in ('debug.html', 'score.json') else 'text')
        self.record(name, vmid=vmid, os=scenario.split('-')[0], scenario=scenario, seed=1, status=status, phase=phase or ('VOID round, no score: x' if void else ''), created='2026-01-01T09:00:00Z', round=d, coachDebugPassphrase=COACH_PASS)
        if scored or void:
            self.row(name=name, scenario=scenario, seed=1, dir=d, **(dict(score=50, max=100, pct=50.0, misses=['missed ' + SECRET], heldOut=held or None) if scored else dict(void=True, voidReason='x', max=None, score=None)))

    def record(self, vm, **k):
        f = f'checkout/lab/proxmox/vms/{vm}.json'
        self.write(f, json.dumps(dict(json.loads(self.read(f) or '{}'), name=vm) | k))

    def rec(self, name):
        return json.loads(self.read(f'checkout/lab/proxmox/vms/{name}.json') or 'null')

    def row(self, **k):
        with open(os.path.join(self.pve_dir, 'results.ndjson'), 'a', encoding='utf-8') as h:
            h.write(json.dumps(dict(ts='2026-01-01T12:00:00.1234567+00:00') | k) + '\n')

    def rows(self):
        return [json.loads(x) for x in self.read('checkout/lab/proxmox/results.ndjson').splitlines()]

    def pwsh(self):
        """The steps that ran, without the config checks."""
        return [x for x in map(json.loads, self.read('pwsh.log').splitlines()) if '-Pve' in x['cmd'] or 'overlay' in x['cmd']]

    def jobs(self):
        return len(os.listdir(self.path('state/jobs'))) if os.path.isdir(self.path('state/jobs')) else 0

    def flag(self, name, on=True):
        if on:
            self.write(name, '')
        elif os.path.exists(self.path(name)):
            os.unlink(self.path(name))

    def outside(self, *args, cwd='/', name='pwsh'):
        """A PowerShell (or another program) that bf did not start. It only sleeps."""
        self.write('outside/' + name, '#!/bin/bash\nwhile :; do sleep 0.2; done\n', 0o755)
        p = subprocess.Popen([self.path('outside', name), *args], env=self.env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        self.others.append(p)
        time.sleep(.3)
        return p

    def start_agent(self):
        """A process named claude in the tmux session. It runs the commands that bf(user='claude') gives it."""
        self.program('claude', '#!/bin/bash\ncd "$FAKE_WORLD"\nwhile :; do if [ -f ask ]; then bash ask > said 2> said-err; echo $? > code.t; rm ask; mv code.t code; fi; sleep 0.1; done\n')
        self.agent = subprocess.Popen([self.path('bin/claude')], start_new_session=True, env=self.env)
        self.write('pane', f'{self.agent.pid}\n')

    def bf(self, *args, user='alice', stdin=None, env=None):
        """-> Answer: code, out, err, d (the parsed JSON when --json was given)."""
        if user == 'claude' and getattr(self, 'agent', None):         # nobody else has this name
            self.write('ask.t', shlex.join([sys.executable, BF, *map(str, args)]))
            os.rename(self.path('ask.t'), self.path('ask'))
            while not os.path.exists(self.path('code')):
                time.sleep(.05)
            r = subprocess.CompletedProcess([], int(self.read('code')), self.read('said'), self.read('said-err'))
            os.unlink(self.path('code'))
            return Answer(r)
        r = subprocess.run([sys.executable, BF, *map(str, args), *(['--as', user] if user else [])], env=self.env | (env or {}), input=stdin or '', capture_output=True, text=True, encoding='utf-8', timeout=90)
        return Answer(r)

    def close(self):
        self.flag('hold', False)
        end = time.time() + 10
        while time.time() < end and any(j['state'] in ('queued', 'running') for j in self.bf('jobs', '--all', '--json').d.get('jobs', [])):
            time.sleep(.1)
        for p in self.others + [self.agent] * bool(self.agent):
            p.kill()
            p.wait()
        self.http.shutdown()
        self.http.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)


class Answer:
    def __init__(self, r):
        self.code, self.out, self.err = r.returncode, r.stdout, r.stderr
        try:
            self.d = json.loads(self.out)
        except ValueError:
            self.d = {}
        self.error = self.d.get('error') or {}

    @property
    def text(self):
        return self.out + self.err

    def __repr__(self):
        return f'exit {self.code}\n{self.out}\n{self.err}'
