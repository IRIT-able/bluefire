#!/usr/bin/env python3
"""Tests of the bf command (lab/proxmox/bf) on a made-up controller: every rule, and attempts to get around it. Linux; no real VM, no network.
One run at a time, and not on a controller that plays: bf looks at every PowerShell of the machine, also at the made-up ones.
    python3 lab/proxmox/tests/bf-command.py [-v] [Class[.test]]"""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
from bf_fakes import BF, COACH_PASS, SCENARIOS, SECRET, World  # noqa: E402
from bfcli import actions, blind, commands, publish, rules  # noqa: E402
from bfcli.cli import build_parser  # noqa: E402
from bfcli.core import BfError  # noqa: E402

DONE, FAILED, USAGE, REFUSED, LOCKED, NOT_FOUND, CANNOT_CHECK, STILL_RUNNING, VOID = range(9)


class Case(unittest.TestCase):
    side = 'windows'

    def setUp(self):
        self.w = World(self.side)
        self.addCleanup(self.w.close)

    def tearDown(self):
        self.assertEqual(self.w.writes, [], 'bf itself sent a changing request to Proxmox')

    def ok(self, *args, code=DONE, **kw):
        r = self.w.bf(*args, **kw)
        self.assertEqual(r.code, code, f'bf {args}: {r}')
        self.no_secret(r)
        return r

    def no(self, code, rule, *args, **kw):
        """Refused with this exit code and rule, and nothing ran."""
        before = self.w.jobs()
        r = self.ok(*args, '--json', code=code, **kw)
        self.assertFalse(r.d['ok'])
        if rule:
            self.assertEqual(r.error.get('rule'), rule, r)
        self.assertEqual(self.w.jobs(), before, 'a step was started although it was refused')
        return r

    secrets_open = False

    def no_secret(self, r):
        self.assertNotIn(COACH_PASS, r.text)
        self.assertNotIn('not-a-real-token', r.text)
        if not self.secrets_open:
            self.assertNotIn(SECRET, r.text)

    def wait_until(self, fn, what='it did not happen'):
        end = time.time() + 15
        while time.time() < end:
            v = fn()
            if v:
                return v
            time.sleep(.05)
        self.fail(what)


# ---------------------------------------------------------------- the whole round
class Round(Case):
    def test_from_build_to_delete(self):
        s = SCENARIOS[self.side][0]
        d = self.ok('build', s, '--seed', 7, '--json').d['job']
        name = d['vm']
        self.assertEqual(name, 'bf-demo-s7' if self.side == 'windows' else 'bfl-debian12-demo-s7')
        w = self.ok('wait', d['id'], '--json')
        self.assertEqual((w.d['job']['state'], w.d['job']['result']['vm']), ('done', name))
        self.assertEqual(self.w.rec(name)['status'], 'ready')
        self.ok('start', name, '--toolkit', 'feature/x', '--wait')
        listed = {f['file']: f['afterScoreOnly'] for f in self.ok('report', name, '--json').d['files']}
        self.assertEqual((listed['readme.txt'], listed['debug.html'], listed['strange.txt']), (False, True, True))
        self.assertIn('the README', self.ok('report', name, 'readme').out)
        self.assertIn('audit', self.ok('report', name, 'deep').out)
        conf = self.w.write('my.conf', 'ADMINS="bob"\n')
        self.ok('config', name, '--check', conf)
        r = self.ok('run', name, conf, '--note', "it's a \"test\"; $(rm -rf /)", '--wait', '--json')
        self.assertEqual((r.d['job']['result']['score'], r.d['job']['result']['max']), (90, 100))
        self.assertEqual(self.w.rows()[-1]['note'], "it's a \"test\"; $(rm -rf /)")
        self.assertIn(f'{name} (VM', self.w.read('round-log.md'))
        self.assertIn('90/100', self.w.read('round-log.md'))
        steps = self.w.pwsh()
        self.assertTrue(all(x['creds'] for x in steps), 'a step ran without the credentials')
        key, val = ('BF_CPZIP', 'refs/heads/feature/x.zip') if self.side == 'windows' else ('BFL_CPBRANCH', 'feature/x')
        for x in steps[1:3]:                                        # paste 1 and paste 2 play the same toolkit branch
            self.assertTrue(x['env'].get(key, '').endswith(val), x['env'])
        self.secrets_open = True                                    # scored: the misses may be read now
        self.assertIn(SECRET, self.ok('misses', name).out)
        self.secrets_open = False
        self.ok('delete', name, '--yes')
        self.assertIsNone(self.w.rec(name))
        self.assertEqual(len(self.w.rows()), 1)
        hist = self.ok('history', '--json').d['history']
        self.assertEqual([x['command'].split()[0] for x in hist], ['build', 'start', 'run', 'delete'])
        self.assertNotIn('not-a-real-token', ''.join(self.w.read(os.path.join(p, f)) for p, _, fs in os.walk(self.w.path('state')) for f in fs))

    def test_step_command_is_what_the_watchdog_looks_for(self):
        """The watchdog finds running steps by the names in the pwsh command line."""
        r = self.ok('build', SCENARIOS[self.side][0], '--seed', 7, '--dry-run', '--json').d['wouldRun']
        self.assertEqual(r[0], 'pwsh')
        self.assertRegex(r[-1], r'\. \./lab/proxmox/pvel?\.ps1; .*New-Pve(Linux)?PracticeVm \'' + SCENARIOS[self.side][0] + "' -Seed 7 -Name 'bfl?-")

    def test_interrupted_run_then_score(self):
        n = 'bf-a-s1' if self.side == 'windows' else 'bfl-a-s1'
        self.w.add(n, 201, status='ready')
        self.ok('start', n, '--wait')
        conf = self.w.write('my.conf', 'X=1\n')
        self.w.flag('interrupt')
        self.ok('run', n, conf, '--wait', code=FAILED)
        self.assertEqual(self.ok('status', n, '--json').d['vms'][0]['next'], f'bf score {n}')
        self.no(REFUSED, 'delete', 'delete', n, '--yes')
        self.ok('score', n, '--wait')
        self.no(USAGE, None, 'score', n)                             # no second row
        self.no(USAGE, None, 'run', n, conf)
        self.ok('score', n, '--again', code=USAGE)
        self.assertEqual(len(self.w.rows()), 1)

    def test_void_round_from_the_pipeline_is_exit_8(self):
        n = 'bf-a-s1' if self.side == 'windows' else 'bfl-a-s1'
        self.w.add(n, 201)
        self.ok('start', n, '--wait')
        self.w.flag('void')
        r = self.ok('run', n, self.w.write('my.conf', 'X=1\n'), '--wait', '--json', code=VOID)
        self.assertEqual(r.d['job']['state'], 'void')
        self.assertIn('VOID', self.w.read('round-log.md'))
        self.ok('delete', n, '--yes')

    def test_void_by_hand(self):
        n = 'bf-a-s1' if self.side == 'windows' else 'bfl-a-s1'
        self.w.add(n, 201)
        self.no(USAGE, None, 'void', n, '--reason', 'x', '--yes')    # no round is open
        self.ok('start', n, '--wait')
        self.no(USAGE, None, 'void', n, '--reason', 'broken')        # needs --yes when nobody is at a terminal
        self.ok('void', n, '--reason', 'broken image', '--yes')
        row = self.w.rows()[-1]
        self.assertEqual((row['void'], row['voidReason'], row['max'], os.path.basename(row['dir'])[:len(n)]), (True, 'broken image', None, n))
        self.assertEqual(self.ok('results', '--json').d['rows'][-1]['kind'], 'void')
        self.assertEqual([x['name'] for x in self.ok('scenarios', '--json').d['scenarios'] if x['rounds']], [])
        self.ok('delete', n, '--yes')

    def test_void_cannot_hide_a_score(self):
        n = 'bf-a-s1' if self.side == 'windows' else 'bfl-a-s1'
        self.w.add(n, 201, scored=True)
        self.no(USAGE, None, 'void', n, '--reason', 'bad score', '--yes')
        self.w.add(n + '2', 202, status='playing', power='running')   # score.json is there, its row is not
        self.w.write(f'checkout/lab/proxmox/rounds/{n}2-20260101-101010/score.json', '{}')
        self.no(REFUSED, 'void', 'void', n + '2', '--reason', 'bad score', '--yes')
        self.w.flag('engine-hangs')                                  # no answer, but its service runs: bf score may still get the row
        self.no(REFUSED, 'void', 'void', n + '2', '--reason', 'bad score', '--yes')

    def test_round_with_a_lost_engine_does_not_get_stuck(self):
        """score.json is there, the row is not, and the program that could write it is gone: void frees the VM."""
        n = 'bf-a-s1' if self.side == 'windows' else 'bfl-a-s1'
        self.w.add(n, 201, status='playing', power='running', phase='settling')
        self.w.write(f'checkout/lab/proxmox/rounds/{n}-20260101-101010/score.json', '{}')
        self.w.flag('engine-gone')
        self.ok('void', n, '--reason', 'the engine is gone', '--yes')
        self.ok('delete', n, '--yes')

    def test_a_start_that_failed_is_started_again(self):
        """A replay start that fails or is cancelled leaves the record on the old round. That never becomes a second score."""
        n = 'bf-a-s1' if self.side == 'windows' else 'bfl-a-s1'
        self.w.add(n, 201, scored=True)
        self.w.flag('fail-start')
        self.ok('start', n, '--wait', code=FAILED)
        self.w.flag('fail-start', False)
        self.not_started(n, rows=1)
        self.w.flag('hold')
        j = self.ok('start', n, '--json').d['job']['id']
        self.wait_until(lambda: self.w.rec(n)['phase'])
        self.assertEqual([self.ok('status', n, '--json').d['vms'][0][k] for k in ('state', 'next')], ['starting', 'wait'])
        self.ok('cancel', j, '--yes')
        self.w.flag('hold', False)
        self.not_started(n, rows=1)
        self.ok('start', n, '--wait')
        self.assertEqual(self.ok('status', n, '--json').d['vms'][0]['state'], 'in a round')
        self.ok('run', n, self.w.write('my.conf', 'X=1\n'), '--wait')
        self.assertEqual(len(self.w.rows()), 2)

    def not_started(self, n, rows):
        v = self.ok('status', n, '--json').d['vms'][0]
        self.assertEqual((v['state'], v['next']), ('not started', f'bf start {n}'))
        self.no(USAGE, None, 'score', n)
        self.no(USAGE, None, 'run', n, self.w.write('my.conf', 'X=1\n'))
        self.no(REFUSED, 'delete', 'delete', n, '--yes')
        self.no(REFUSED, 'one-step', 'rollback', n, '--yes')
        self.assertEqual(len(self.w.rows()), rows)

    def test_a_void_round_never_becomes_played(self):
        n = 'bf-a-s1' if self.side == 'windows' else 'bfl-a-s1'
        self.w.add(n, 201, void=True)
        self.no(USAGE, None, 'score', n)
        self.w.flag('fail-start')
        self.ok('start', n, '--wait', code=FAILED)
        self.not_started(n, rows=1)
        self.w.record(n, status='playing')                           # whatever the record says: this round has its row
        self.no(USAGE, None, 'score', n)
        self.no(USAGE, None, 'run', n, self.w.write('my.conf', 'X=1\n'))
        self.w.record(n, status='played')
        self.assertEqual([x['name'] for x in self.ok('scenarios', '--json').d['scenarios'] if x['rounds']], [])
        self.ok('void', n, '--reason', 'does not start any more', '--yes')
        self.assertEqual((self.w.rows()[-1]['void'], self.w.rows()[-1]['dir']), (True, ''))
        self.ok('delete', n, '--yes')

    def test_the_fixes_run_once(self):
        """Also when nobody sees the process that runs them: the phase in the record is enough."""
        n = 'bf-a-s1' if self.side == 'windows' else 'bfl-a-s1'
        conf = self.w.write('my.conf', 'X=1\n')
        for ph in ('CP-Run (paste 2)', 'run-all.sh --apply (paste 2)', 'settling: 60 s', 'ending the round'):
            self.w.add(n, 201, status='playing', power='running', phase=ph)
            self.no(REFUSED, 'one-step', 'run', n, conf)
            self.assertEqual(self.ok('status', n, '--json').d['vms'][0]['next'], f'bf score {n}')


class RoundLinux(Round):
    side = 'linux'


# ---------------------------------------------------------------- jobs
class Jobs(Case):
    def test_detached_job_survives_its_shell(self):
        """bf runs under a shell that is killed with its whole session, as when an ssh connection drops."""
        self.w.flag('hold')
        p = subprocess.Popen(['bash', '-c', f'{sys.executable} {BF} build {SCENARIOS["windows"][0]} --seed 7 --wait --as alice; sleep 60'], env=self.w.env, start_new_session=True, stdout=subprocess.DEVNULL)
        self.wait_until(lambda: any(j['state'] == 'running' for j in self.ok('jobs', '--json').d['jobs']))
        os.killpg(p.pid, 9)
        p.wait()
        self.ok('wait', 'last', '--minutes', '0.01', code=STILL_RUNNING)
        self.w.flag('hold', False)
        self.ok('wait')
        self.assertEqual(self.w.rec('bf-demo-s7')['status'], 'ready')

    def test_failed_build(self):
        self.w.flag('fail')
        r = self.ok('build', SCENARIOS['windows'][0], '--seed', 7, '--wait', '--json', code=FAILED)
        self.assertIn('failed inside the VM', r.d['job']['why'])
        self.assertIn('withheld', self.ok('logs').out)
        self.no(REFUSED, 'blind', 'logs', '--raw')
        self.ok('build-log', 'bf-demo-s7')
        f = self.w.path('kept.log')
        self.ok('build-log', 'bf-demo-s7', '--save', f)
        self.assertEqual((os.stat(f).st_mode & 0o777, SECRET in self.w.read(f)), (0o600, True))
        self.ok('build-log', 'bf-demo-s7', '--save', f, code=USAGE)
        self.ok('delete', 'bf-demo-s7', '--yes')

    def test_cancel_and_lost(self):
        self.w.flag('hold')
        j = self.ok('build', SCENARIOS['windows'][0], '--seed', 7, '--json').d['job']['id']
        self.wait_until(lambda: self.w.rec('bf-demo-s7'))
        self.no(USAGE, None, 'cancel', j)
        self.ok('cancel', j, '--yes')
        self.ok('wait', j, code=FAILED)
        j = self.ok('resume', 'bf-demo-s7', '--json', code=DONE).d.get('job')
        self.assertTrue(j)
        pid = json.loads(self.w.read(f"state/jobs/{j['id']}/job.json")).get('pid')
        if pid:
            try:
                os.kill(pid, 9)
            except ProcessLookupError:
                pass
        r = self.ok('wait', j['id'], '--json', code=FAILED)
        self.assertIn(r.d['job']['state'], ('lost', 'failed'))
        self.w.flag('hold', False)

    def test_one_step_at_a_time(self):
        self.w.add('bf-a-s1', 201)
        self.w.flag('hold')
        self.ok('start', 'bf-a-s1')
        for c in (['start', 'bf-a-s1'], ['power', 'off', 'bf-a-s1', '--yes'], ['snapshot', 'bf-a-s1', 'x1'], ['delete', 'bf-a-s1', '--yes'], ['void', 'bf-a-s1', '--reason', 'x', '--yes']):
            with self.subTest(c):
                r = self.ok(*c, '--json', code=LOCKED)
                self.assertEqual(r.error['rule'], 'one-step')

    def test_step_started_without_bf_blocks(self):
        """An agent's own pwsh command counts as a running step."""
        self.w.add('bf-a-s1', 201, scored=True)
        self.w.flag('hold')
        p = subprocess.Popen([self.w.path('bin/pwsh'), '-Command', ". ./lab/proxmox/pve.ps1; Invoke-PveRun 'bf-a-s1' x"], env=self.w.env, stdout=subprocess.DEVNULL)
        try:
            time.sleep(.3)
            self.no(LOCKED, 'one-step', 'delete', 'bf-a-s1', '--yes')
            self.assertIn('wait', self.ok('status', '--json').d['vms'][0]['next'])
        finally:
            p.kill()
            p.wait()

    def test_build_started_without_bf(self):
        """An agent's build names only the scenario; the dashboard's pusher and the live screen are no steps."""
        self.w.add('bf-demo-s3', 201, status='building', power='running')
        self.w.write('agent/pwsh', '#!/bin/bash\nwhile :; do sleep 0.2; done\n', 0o755)
        ps = []
        try:
            for name in ('push.ps1', 'watch.ps1', 'build.ps1'):
                f = self.w.write('agent/' + name, '. pve.ps1; $x; Start-PveRound; New-PvePracticeVm $args[0] #' * 2)
                ps.append(subprocess.Popen([self.w.path('agent/pwsh'), '-File', f] + SCENARIOS['windows'][:name == 'build.ps1'], env=self.w.env))
            time.sleep(.5)
            r = self.ok('status', '--json')
            self.assertEqual(r.d['vms'][0]['next'], 'wait')
            self.assertIn(str(ps[2].pid), r.d['vms'][0]['busy'])
            self.no(LOCKED, 'one-step', 'resume', 'bf-demo-s3')
            ps[2].kill()
            ps[2].wait()
            self.assertEqual(self.ok('status', '--json').d['vms'][0]['next'], 'bf resume bf-demo-s3')
            self.ok('update', 'engine', '--platform', 'linux', '--dry-run')     # the two others are not in its way
        finally:
            for p in ps:
                p.kill()
                p.wait()

    def test_scripts_are_found_as_powershell_finds_them(self):
        self.w.add('bf-a-s1', 201, status='playing', power='running')
        self.w.write('home/logs/r.ps1', "Set-Location x; . ./more.ps1\n")
        self.w.write('home/logs/more.ps1', "Invoke-PveRun 'bf-a-s1' x\n")
        for args, cwd in ((['-File', 'r.ps1'], 'home/logs'), (['-NoProfile', 'logs/r.ps1'], 'home'), (['-Command', '. $HOME/logs/r.ps1'], ''), (['-Command', '. ~/logs/r.ps1'], ''), (['-c', "cd logs; ./r.ps1"], 'home'),
                          (['-Command', '& "${HOME}/logs/r.ps1"'], ''), (['-File', self.w.path('home/logs/r.ps1')], '')):
            with self.subTest(args):
                p = self.w.outside(*args, cwd=self.w.path(cwd))
                self.no(LOCKED, 'one-step', 'void', 'bf-a-s1', '--reason', 'x', '--yes')
                p.kill()
                p.wait()

    def test_a_powershell_nobody_can_read_blocks(self):
        self.w.add('bf-a-s1', 201)
        for args in ([], ['-NoExit'], ['-Command', '-'], ['-EncodedCommand', 'QQ=='], ['-File', '/nowhere/x.ps1'], ['-Command', '. $where/x.ps1']):
            with self.subTest(args):
                p = self.w.outside(*args)
                self.no(CANNOT_CHECK, 'one-step', 'start', 'bf-a-s1')
                self.no(CANNOT_CHECK, 'one-step', 'build', SCENARIOS['windows'][0])
                self.assertIn(str(p.pid), ' '.join(self.ok('status', '--json').d['warnings']))
                p.kill()
                p.wait()
        self.w.write('checkout/lab/proxmox/tests/rounds.ps1', '. ./lab/proxmox/pve.ps1; Start-PveRound bf-a-s1')
        self.w.outside('-NoProfile', '-File', 'lab/proxmox/tests/rounds.ps1', cwd=self.w.path('checkout'))          # a test with made-up VMs is no step
        self.w.outside('-NoProfile', '-Command', 'Get-Date')
        self.ok('start', 'bf-a-s1', '--wait')

    def test_names_cannot_carry_commands(self):
        for bad in ("bf-a'; Remove-PveVm 'b", 'a b', '../x', '$(id)', 'a\nb', '-x;id', ''):
            for c in (['start', bad], ['delete', bad, '--yes'], ['build', bad], ['report', bad], ['score', bad]):
                with self.subTest(c):
                    r = self.w.bf(*c, '--json')
                    self.assertEqual(r.code, USAGE, r)
        self.assertEqual(self.w.pwsh(), [])
        self.assertRaises(BfError, rules.check_name, "x'y")
        self.assertRaises(BfError, rules.check_name, 'x\n')
        self.w.add('bf-a-s1', 201)
        self.no(USAGE, None, 'start', 'bf-a-s1', '--toolkit', "x'; id")
        self.no(USAGE, None, 'snapshot', 'bf-a-s1', "x'; id")
        self.no(USAGE, None, 'rollback', 'bf-a-s1', '--to', 'x/../y', '--yes')
        self.w.config(**{**json.loads(self.w.read('bf.json')), 'toolkitBranch': "x'; touch /tmp/pwn; '"})
        self.no(USAGE, None, 'start', 'bf-a-s1')

    def test_a_damaged_job_record(self):
        for i, x in enumerate(('[]', 'null', '{"id": 5}', '{')):
            self.w.write(f'state/jobs/w{i + 1}/job.json', x)
        r = self.w.bf('jobs', '--json')
        self.assertTrue(r.d, r)
        self.assertNotIn('Traceback', r.err)


# ---------------------------------------------------------------- deleting
class Delete(Case):
    def test_only_recorded_vms(self):
        self.w.set_vm(300, name='somebody-elses', pool='colby-pool', status='stopped', template=0, gb=10, snaps=[])
        self.no(REFUSED, 'delete', 'delete', 'somebody-elses', '--yes')
        self.no(REFUSED, 'delete', 'delete', 'tpl-win11', '--yes')
        self.no(USAGE, None, 'delete', '../../x', '--yes')

    def test_not_a_template(self):
        self.w.add('bf-a-s1', 201, scored=True, template=1)
        self.no(REFUSED, 'delete', 'delete', 'bf-a-s1', '--yes')

    def test_number_was_reused(self):
        self.w.add('bf-a-s1', 201, scored=True)
        self.w.set_vm(201, name='other', configName='other')
        self.no(REFUSED, 'delete', 'delete', 'bf-a-s1', '--yes')
        self.w.set_vm(201, name='bf-a-s1', configName='other')        # the cluster list is ten seconds old, the VM's own configuration is not
        self.no(REFUSED, 'delete', 'delete', 'bf-a-s1', '--yes')

    def test_other_pool(self):
        for pool in ('colby-linux', 'homelab', None):
            self.w.add('bf-a-s1', 201, scored=True, pool=pool)
            r = self.w.bf('delete', 'bf-a-s1', '--yes', '--json')
            self.assertIn(r.code, (REFUSED, CANNOT_CHECK), r)
        self.assertEqual(self.w.pwsh(), [])

    def test_only_when_finished(self):
        self.w.add('bf-a-s1', 201)
        self.w.add('bf-b-s1', 202, status='playing', power='running')
        self.w.add('bf-c-s1', 203, status='building', power='running')
        self.w.add('bf-d-s1', 204, scored=True, phase='settling')
        for n in 'abcd':
            self.no(REFUSED, 'delete', 'delete', f'bf-{n}-s1', '--yes')

    def test_old_score_of_the_same_name_does_not_count(self):
        """A rebuilt image with the name of a scored one is unplayed."""
        self.w.add('bf-a-s1', 201, scored=True)
        self.w.record('bf-a-s1', created='2026-02-01T00:00:00Z', status='ready', round='')
        self.no(REFUSED, 'delete', 'delete', 'bf-a-s1', '--yes')

    def test_scored_but_files_are_missing(self):
        self.w.add('bf-a-s1', 201, scored=True)
        self.w.write('checkout/lab/proxmox/rounds/bf-a-s1-20260101-101010/score.json', '')
        self.no(REFUSED, 'delete', 'delete', 'bf-a-s1', '--yes')

    def test_protected_numbers(self):
        for i in (118, 135, 137, 139, 145, 150):
            with self.subTest(i):
                self.w.add(f'bf-p-s{i}', i, scored=True)
                self.no(REFUSED, 'protected', 'delete', f'bf-p-s{i}', '--yes')
        for i in (135, 139, 145, 150):
            for c in (['start'], ['snapshot', 'x1'], ['rollback', '--yes'], ['score']):
                self.no(REFUSED, 'protected', c[0], f'bf-p-s{i}', *c[1:])
            self.no(REFUSED, 'protected', 'power', 'on', f'bf-p-s{i}')
            self.no(REFUSED, 'protected', 'power', 'off', f'bf-p-s{i}', '--yes')
        self.assertEqual(rules.NEVER_DELETE, (118, 135, 137, 139, 145, 150))
        self.w.start_agent()
        self.no(REFUSED, 'protected', 'delete', 'bf-p-s118', '--yes', user='claude')

    def test_protected_number_in_a_forged_record(self):
        """A record edited to another number, or with the number as text, does not get around the list."""
        self.w.add('bf-p-s1', 118, scored=True)
        self.w.record('bf-p-s1', vmid='118')
        self.no(REFUSED, 'protected', 'delete', 'bf-p-s1', '--yes')
        self.w.record('bf-p-s1', vmid=201)
        self.w.set_vm(201, name='x', pool='colby-pool', status='stopped', template=0, gb=1)
        self.no(REFUSED, 'delete', 'delete', 'bf-p-s1', '--yes')
        for v, code in ((None, REFUSED), (0, REFUSED), (-1, REFUSED), (True, CANNOT_CHECK), ('118; 5', CANNOT_CHECK), ([118], CANNOT_CHECK), ('\u00b2', CANNOT_CHECK), ('\u0661\u0661\u0668', CANNOT_CHECK)):
            self.w.record('bf-p-s1', vmid=v)
            self.no(code, None, 'delete', 'bf-p-s1', '--yes')
        self.w.record('bf-p-s1', vmid=118)
        self.w.record('bf-p-s1', name='bf-other')
        self.no(REFUSED, 'delete', 'delete', 'bf-p-s1', '--yes')

    def test_needs_yes_and_dry_run_deletes_nothing(self):
        self.w.add('bf-a-s1', 201, scored=True)
        self.no(USAGE, None, 'delete', 'bf-a-s1')
        self.ok('delete', 'bf-a-s1', '--dry-run')
        self.assertTrue(self.w.rec('bf-a-s1'))
        self.assertEqual(self.w.pwsh(), [])
        self.assertEqual(self.w.read('state/owner.json'), '')
        self.assertEqual(len(self.ok('history', '--json').d['history']), 1)      # the refused try is kept, the dry run is not

    def test_proxmox_does_not_answer(self):
        self.w.add('bf-a-s1', 201, scored=True)
        self.w.proxmox_down = True
        self.no(CANNOT_CHECK, None, 'delete', 'bf-a-s1', '--yes')
        self.assertEqual(self.ok('status', code=CANNOT_CHECK).out.count('bf-a-s1'), 2)

    def test_already_gone(self):
        self.w.add('bf-a-s1', 201, scored=True)
        d = self.w.vms()
        d.pop('201')
        self.w.write('proxmox.json', json.dumps(d))
        self.ok('delete', 'bf-a-s1', '--yes')
        self.assertIn("if (Test-PveVmOurs 201 'bf-a-s1') { throw", self.w.pwsh()[-1]['cmd'])

    def test_checked_again_in_the_same_process(self):
        cmd = actions.body(type('C', (), dict(side='windows')), 'delete', 'bf-a-s1', 201, gone=False)
        i = cmd.index("Remove-PveVm 'bf-a-s1'")
        for x in ("[int]$v.vmid -ne 201", "$c.name -cne 'bf-a-s1' -or $c.template", "Test-PveVmOurs 201 'bf-a-s1'"):
            self.assertLess(cmd.index(x), i)

    def test_a_bad_record_stops_nothing_else(self):
        """Valid JSON that is no record: that VM is refused, every other command goes on and still answers in JSON."""
        self.w.add('bf-a-s1', 201)
        for text in ('[]', 'null', '7', '{', '{"vmid": {"a": 1}, "status": ["x"], "scenario": 5}', '{"vmid": "\u00b2", "status": "ready"}', '{"vmid": 202, "phase": 7}'):
            with self.subTest(text):
                self.w.write('checkout/lab/proxmox/vms/bf-z-s1.json', text)
                self.assertIn('bf-z-s1', self.ok('status', '--json').out)
                self.ok('build', SCENARIOS['windows'][0], '--dry-run', '--json')
                self.no(CANNOT_CHECK, None, 'delete', 'bf-z-s1', '--yes')
        os.unlink(self.w.path('checkout/lab/proxmox/vms/bf-z-s1.json'))
        self.w.row(ts=5, name='bf-a-s1')
        self.w.row(ts='x', name=None, dir=7, misses='x', scenario=['q'], note=4, auditCoverage=[], pct='9')
        for c in ('status', 'results', 'scenarios', 'misses', 'coverage'):
            r = self.w.bf(c, '--json')
            self.assertEqual((bool(r.d), 'Traceback' in r.err), (True, False), r)
        self.w.write('state/history.ndjson', '[]\n{"at": 1}\ncut')
        self.ok('history')

    def test_there_is_no_other_way_to_delete(self):
        for c in (['delete', '201', '--yes'], ['delete', '--vmid', '201', '--yes'], ['delete', 'bf-a-s1', '--force'], ['snapshots', 'bf-a-s1', '--delete']):
            self.assertNotEqual(self.w.bf(*c).code, DONE)
        self.assertEqual(self.w.pwsh(), [])
        src = ''.join(open(os.path.join(os.path.dirname(HERE), 'bfcli', f)).read() for f in os.listdir(os.path.join(os.path.dirname(HERE), 'bfcli')) if f.endswith('.py'))
        self.assertEqual(len(re.findall(r'Remove-Pve\w+ ', src)), 2)      # both in actions.body('delete')
        self.assertNotRegex(src, r'Invoke-Pve (DELETE|PUT)')


# ---------------------------------------------------------------- slots and disk
class Limits(Case):
    def full(self, n):
        for i in range(n):
            self.w.add(f'bf-r{i}-s1', 210 + i, status='playing', power='running', gb=1)

    def test_no_fourth_running_vm(self):
        self.full(3)
        self.w.add('bf-a-s1', 201)
        self.no(REFUSED, 'slots', 'build', SCENARIOS['windows'][0])
        self.no(REFUSED, 'slots', 'start', 'bf-a-s1')
        self.no(REFUSED, 'slots', 'power', 'on', 'bf-a-s1')
        self.assertEqual(self.ok('start', 'bf-a-s1', '--dry-run', '--json', code=REFUSED).d['checks'][-1]['rule'], 'slots')

    def test_a_running_vm_keeps_its_slot(self):
        self.full(3)
        self.w.record('bf-r0-s1', status='ready', round='')
        self.ok('start', 'bf-r0-s1', '--wait')

    def test_builds_that_are_not_up_yet_count(self):
        self.full(2)
        self.w.flag('hold')
        self.w.flag('slow-clone')
        self.ok('build', SCENARIOS['windows'][0])
        self.no(REFUSED, 'slots', 'build', SCENARIOS['windows'][1])

    def test_four_at_once(self):
        """Four commands at the same moment: three get a slot."""
        self.w.flag('hold')
        self.w.flag('slow-clone')
        for i in range(4):
            self.w.add(f'bf-a{i}-s1', 201 + i, gb=1)
        ps = [subprocess.Popen([sys.executable, BF, 'start', f'bf-a{i}-s1', '--as', 'alice'], env=self.w.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(4)]
        self.assertEqual(sorted(p.wait() for p in ps), [DONE, DONE, DONE, REFUSED])

    def test_several_builds_in_one_command(self):
        self.full(2)
        self.w.flag('hold')
        r = self.ok('build', *SCENARIOS['windows'][:2], '--json', code=FAILED)       # 3 would say that nothing was changed
        self.assertEqual([bool(x.get('job')) for x in r.d['builds']], [True, False])
        self.assertEqual(r.d['builds'][1]['error']['rule'], 'slots')
        self.ok('build', *SCENARIOS['windows'][1:], '--json', code=REFUSED)          # none started

    def test_template_work_needs_a_slot(self):
        """template finish may switch the template's VM on."""
        self.w.set_vm(230, name='tpl2-win11', pool='colby-pool', status='stopped', template=0, gb=40, snaps=[])
        self.no(NOT_FOUND, None, 'template', 'finish', 'win11')
        self.w.set_pve(newTemplates=dict(win11=230))
        self.full(3)
        self.no(REFUSED, 'slots', 'template', 'finish', 'win11')
        self.w.set_vm(212, status='stopped')
        self.w.flag('hold')
        self.ok('template', 'finish', 'win11')
        self.no(REFUSED, 'slots', 'build', SCENARIOS['windows'][0])                   # counted before its VM is up
        self.w.set_vm(230, status='running')
        self.no(REFUSED, 'slots', 'build', SCENARIOS['windows'][0])
        self.w.set_vm(211, status='stopped')
        self.ok('build', SCENARIOS['windows'][0], '--dry-run')                        # and only once when it is

    def test_template_work_without_bf_counts(self):
        self.full(2)
        self.w.outside('-Command', '. ./lab/proxmox/pve.ps1; Complete-PveTemplate win11')
        self.no(REFUSED, 'slots', 'build', SCENARIOS['windows'][0])

    def test_disk_share(self):
        self.w.add('bf-big-s1', 201, gb=350 - 72 - 40 + 1)            # with the two templates: 1 GB too much for a 40 GB clone, enough for 32
        self.no(REFUSED, 'disk', 'build', 'windows11-sample-easy')
        self.ok('build', 'winserver2022-demo-hard', '--wait')

    def test_disk_of_a_build_that_starts_counts(self):
        self.w.add('bf-big-s1', 201, gb=350 - 72 - 60)
        self.w.flag('hold')
        self.w.flag('slow-clone')
        self.ok('build', 'windows11-sample-easy')
        self.no(REFUSED, 'disk', 'build', 'windows11-other-medium')

    def test_both_pools_together(self):
        self.w.set_vm(300, name='l', pool='colby-linux', status='stopped', template=0, gb=500)
        self.no(REFUSED, 'disk', 'build', SCENARIOS['windows'][0])

    def test_nothing_raises_a_limit(self):
        self.full(3)
        self.w.set_pve(runningLimit=9, diskLimitGB=99999)
        self.no(REFUSED, 'slots', 'build', SCENARIOS['windows'][0])
        self.assertEqual(self.ok('limits', '--json').d['runningMax'], 3)
        for e in ({'BF_RUNNING_LIMIT': '9'}, {'RUNNING_PER_SIDE': '9'}):
            self.no(REFUSED, 'slots', 'build', SCENARIOS['windows'][0], env=e)
        cfg = json.loads(self.w.read('bf.json'))
        self.w.config(**cfg, runningLimit=9)
        self.ok('limits', code=USAGE)                                # an unknown setting is an error, not ignored
        self.w.config(**cfg)
        for o in ('--force', '--limit', '--max=9', '--no-limits'):
            self.ok('build', SCENARIOS['windows'][0], o, code=USAGE)
        for v in (0, -1, None, 'many', True):
            self.assertEqual(rules.lower(3, v), 3)

    def test_pve_json_can_lower_it(self):
        self.full(2)
        self.w.set_pve(runningLimit=2)
        self.no(REFUSED, 'slots', 'build', SCENARIOS['windows'][0])

    def test_wrong_pool_in_pve_json(self):
        self.w.set_pve(pool='homelab')
        self.no(CANNOT_CHECK, 'pools', 'build', SCENARIOS['windows'][0])


# ---------------------------------------------------------------- blind
class Blind(Case):
    def test_nothing_shows_a_scenario_before_its_score(self):
        self.w.add('bf-a-s1', 201, status='playing', power='running')
        s, r = SCENARIOS['windows'][0], 'bf-a-s1-20260101-101010'
        for c in (['scenarios', 'show', s], ['report', 'bf-a-s1', 'debug'], ['report', r, 'debug.html'], ['report', 'bf-a-s1', 'score'], ['report', 'bf-a-s1', 'unknown.txt'], ['misses', 'bf-a-s1'], ['misses', r],
                  ['coverage', 'bf-a-s1'], ['key', 'bf-a-s1'], ['guest', 'bf-a-s1', self.w.write('x.ps1', 'dir')]):
            with self.subTest(c):
                self.no(REFUSED, 'blind', *c)
        for c in (['report', 'bf-a-s1', '../../results.ndjson'], ['report', 'bf-a-s1', '..'], ['report', 'bf-a-s1', '.x']):
            self.no(NOT_FOUND, None, *c)

    def test_everything_that_reads_keeps_quiet(self):
        """Every reading command, text and JSON, on a side with an open round, a failed build and an unplayed scenario."""
        self.w.add('bf-a-s1', 201, status='playing', power='running')
        self.w.add('bf-b-s1', 202, status='failed')
        self.w.record('bf-b-s1', error='could not plant ' + SECRET)
        self.w.add('bf-c-s1', 203, scored=True)
        for c in ('status', 'scenarios', 'results', 'limits', 'jobs', 'history', 'owner', 'versions', 'doctor', 'rules', 'snapshots bf-a-s1', 'report bf-a-s1', 'report bf-a-s1 readme', 'config bf-a-s1', 'build-log bf-b-s1', 'engine bf-a-s1',
                  'watchdog', 'template', 'agent'):
            for j in ([], ['--json']):
                with self.subTest(c, json=bool(j)):
                    r = self.w.bf(*c.split(), *j)
                    self.no_secret(r)
                    self.assertIn(r.code, (DONE, FAILED), r)

    def test_validate_says_yes_or_no_only(self):
        s = SCENARIOS['windows'][0]
        self.ok('scenarios', 'validate', s)
        self.w.write(f'blind/scenarios/{s}.yaml', f'INVALID {SECRET}')
        self.ok('scenarios', 'validate', s, '--save', self.w.path('why.txt'), code=FAILED)
        self.assertIn(SECRET, self.w.read('why.txt'))
        self.assertEqual(os.stat(self.w.path('why.txt')).st_mode & 0o777, 0o600)
        self.w.write('why.txt', 'do not lose')
        self.ok('scenarios', 'validate', s, '--save', self.w.path('why.txt'), code=USAGE)
        self.assertEqual(self.w.read('why.txt'), 'do not lose')
        self.ok('scenarios', 'validate', *SCENARIOS['windows'], '--save', self.w.path('all.txt'), code=FAILED)
        self.assertEqual([x for x in SCENARIOS['windows'] if f'validate {x}.yaml' not in self.w.read('all.txt')], [])        # not only the last one

    def test_old_answers_are_closed_while_the_scenario_is_played(self):
        self.w.add('bf-a-s1', 201, scored=True, power='running')
        old = 'bf-a-s1-20260101-101010'
        asks = (['misses', 'bf-a-s1'], ['misses', old], ['report', old, 'debug'], ['coverage', 'bf-a-s1'], ['key', 'bf-a-s1'], ['guest', 'bf-a-s1', self.w.write('x.ps1', 'dir')])
        self.secrets_open = True
        self.ok('misses', 'bf-a-s1')
        self.ok('report', old, 'debug')
        self.secrets_open = False
        self.w.add('bf-a-s2', 202, status='playing', power='running')
        for c in asks:
            with self.subTest(c):
                self.no(REFUSED, 'blind', *c)
        self.w.bf('misses')                                          # all rounds together: checked by no_secret
        self.no_secret(self.w.bf('misses', '--json'))

    def test_rerun_shows_the_newest(self):
        self.w.add('bf-a-s1', 201, status='playing', power='running')
        d = self.w.rec('bf-a-s1')['round']
        self.w.write(d + '/audit-rerun.txt', 'old audit')
        os.utime(d + '/audit-rerun.txt', (1, 1))
        self.w.write(d + '/forensics-rerun.txt', 'new forensics')
        self.assertIn('new forensics', self.ok('report', 'bf-a-s1', 'rerun').out)
        self.assertIn('new forensics', self.ok('report', 'bf-a-s1', 'forensics-rerun.txt').out)
        self.assertIn('old audit', self.ok('report', 'bf-a-s1', 'audit-rerun.txt').out)

    def test_a_failed_build_log_leaves_no_file(self):
        self.w.add('bf-a-s1', 201, status='failed', power='running')
        f, real = self.w.path('log.txt'), self.w.read('bin/pwsh')
        self.w.program('pwsh', '#!/bin/sh\nexit 1\n')
        self.no(CANNOT_CHECK, None, 'build-log', 'bf-a-s1', '--save', f)
        self.w.program('pwsh', real)
        self.ok('build-log', 'bf-a-s1', '--save', f)

    def test_replay_closes_the_scenario_again(self):
        """Scored once, now a second image of it is waiting to be played."""
        self.w.add('bf-a-s1', 201, scored=True)
        self.secrets_open = True
        self.ok('scenarios', 'show', SCENARIOS['windows'][0])
        self.w.add('bf-a-s2', 202)
        self.no(REFUSED, 'blind', 'scenarios', 'show', SCENARIOS['windows'][0])

    def test_guest_is_closed_again_during_a_replay(self):
        self.w.add('bf-a-s1', 201, scored=True, power='running')
        f = self.w.write('x.ps1', 'dir')
        self.ok('guest', 'bf-a-s1', f)
        self.w.record('bf-a-s1', status='playing', phase='waiting for the config')
        self.no(REFUSED, 'blind', 'guest', 'bf-a-s1', f)
        self.no(REFUSED, 'blind', 'key', 'bf-a-s1')

    def test_held_out_never_shows_misses(self):
        self.w.add('bf-a-s1', 201, scored=True, held=True)
        self.w.add('bf-b-s1', 202, scored=True, scenario=SCENARIOS['windows'][1])
        self.w.write('checkout/lab/proxmox/held-out.txt', SCENARIOS['windows'][1] + '\n')
        for n in 'ab':
            for c in (['misses', f'bf-{n}-s1'], ['report', f'bf-{n}-s1', 'debug'], ['key', f'bf-{n}-s1']):
                self.no(REFUSED, 'blind', *c)
        self.no(REFUSED, 'blind', 'scenarios', 'show', SCENARIOS['windows'][1])
        self.w.add('bf-c-s1', 203, scenario=SCENARIOS['windows'][2])
        self.w.add('bf-c-s1', 203, scored=True, scenario=SCENARIOS['windows'][2])
        self.w.row(name='bf-old-s1', scenario=SCENARIOS['windows'][2], score=1, max=2, note='HELD-OUT first pass', dir='')      # marked before there was a field for it
        self.no(REFUSED, 'blind', 'misses', 'bf-c-s1')
        self.assertIn('50/100', self.ok('results').out)               # its totals are shown

    def test_hold_out_only_before_the_first_score(self):
        self.ok('scenarios', 'hold-out', SCENARIOS['windows'][1])
        self.w.add('bf-a-s1', 201, scored=True)
        self.no(REFUSED, 'blind', 'scenarios', 'hold-out', SCENARIOS['windows'][0])

    def test_public_scenarios_are_not_built(self):
        self.no(REFUSED, 'public', 'build', 'windows11-public-easy')
        self.w.write('blind/scenarios/windows11-public-easy.yaml', 'a copy in the blind tree')
        self.no(REFUSED, 'public', 'build', 'windows11-public-easy')
        self.no(NOT_FOUND, None, 'build', 'windows11-nothing-easy')
        self.ok('scenarios', 'add', '--file', self.w.write('windows11-public-easy.yaml', 'x'), code=REFUSED)

    def test_add_a_scenario(self):
        f = self.w.write('windows11-fresh-easy.yaml', f'x: {SECRET}\n')
        self.ok('scenarios', 'add', '--file', f, '--dry-run')
        self.assertEqual(self.w.read('blind/scenarios/windows11-fresh-easy.yaml'), '')
        self.ok('scenarios', 'add', '--file', f)
        self.assertIn(SECRET, self.w.read('blind/scenarios/windows11-fresh-easy.yaml'))
        self.ok('scenarios', 'add', '--file', f, code=USAGE)          # never overwritten
        self.ok('scenarios', 'add', '--file', '-', '--name', 'windows11-broken-easy', stdin='INVALID', code=FAILED)
        self.ok('scenarios', 'add', '--file', '-', '--name', 'debian12-wrong-side', stdin='x', code=USAGE)

    def test_build_lines(self):
        shown = ["bf-a-s1 (VM 201, seed 7) building...", "DONE: bf-a-s1 ready (snapshot 'practice'). Key: bf-a-s1.key.html", '']
        for x in shown:
            self.assertEqual(blind.build_line(x), (x, False))
        for x in (f'planting {SECRET}', f'user {SECRET} (VM 201, seed 7) building...', f'bf-a-s1 FAILED: could not plant {SECRET}', f'\x1b[31mbf-a-s1 FAILED: {SECRET}\x1b[0m', f'set PVE_HOST {SECRET}',
                  f'Proxmox task UPID:x : start failed {SECRET}', f'DONE: bf-a-s1 ready {SECRET}', f'bf-a-s1 already exists {SECRET}'):
            s, hidden = blind.build_line(x)
            self.assertNotIn(SECRET, s or '')
            self.assertTrue(hidden, x)


# ---------------------------------------------------------------- old protected VMs
class Replay(Case):
    def test_only_after_a_snapshot_of_the_present_state(self):
        self.w.add('bf-old-s1', 118, scored=True)
        for c in (['start', 'bf-old-s1'], ['rollback', 'bf-old-s1', '--yes'], ['power', 'on', 'bf-old-s1']):
            self.no(REFUSED, 'protected', *c)
        self.ok('snapshot', 'bf-old-s1', 'prereplay-20260101')
        self.ok('snapshot', 'bf-old-s1', 'prereplay-20260101', code=USAGE)
        self.ok('start', 'bf-old-s1', '--wait')
        self.no(REFUSED, 'protected', 'delete', 'bf-old-s1', '--yes')

    def test_snapshot_names(self):
        self.w.add('bf-a-s1', 201)
        for n in ('practice', 'Practice', 'current', '1x', 'a' * 41):
            self.no(USAGE, None, 'snapshot', 'bf-a-s1', n)

    def test_rollback_not_during_a_round(self):
        self.w.add('bf-a-s1', 201, status='playing', power='running')
        self.no(REFUSED, 'one-step', 'rollback', 'bf-a-s1', '--yes')
        self.no(USAGE, None, 'power', 'off', 'bf-a-s1')
        self.w.add('bf-b-s1', 202, scored=True, power='running')
        self.ok('rollback', 'bf-b-s1', '--yes')
        self.no(NOT_FOUND, None, 'rollback', 'bf-b-s1', '--to', 'nothing', '--yes')


# ---------------------------------------------------------------- who drives
class Owner(Case):
    def test_first_command_claims(self):
        self.w.add('bf-a-s1', 201)
        self.ok('start', 'bf-a-s1', '--wait', user='alice')
        self.assertEqual(self.ok('owner', '--json').d['owner']['operator'], 'alice')
        self.w.add('bf-b-s1', 202)
        for c in (['start', 'bf-b-s1'], ['build', SCENARIOS['windows'][0]], ['update', 'scripts'], ['scenarios', 'add', '--file', self.w.write('windows11-n-easy.yaml', 'x')]):
            self.no(LOCKED, 'owner', *c, user='bob')
        self.no(LOCKED, 'owner', 'release', user='bob')
        self.ok('release', user='alice')
        self.ok('start', 'bf-b-s1', '--wait', user='bob')

    def test_agent_holds_its_side(self):
        self.w.add('bf-a-s1', 201)
        self.w.start_agent()
        self.no(LOCKED, 'owner', 'start', 'bf-a-s1')
        self.no(LOCKED, 'owner', 'claim', '--take', 'I want it', '--yes')
        self.ok('start', 'bf-a-s1', '--wait', user='claude')          # the agent itself may use bf
        self.no(USAGE, None, 'agent', 'stop', 'my turn')              # needs --yes
        self.no(USAGE, None, 'agent', 'stop', '--yes')                # needs a reason
        self.ok('agent', 'stop', 'my turn', '--yes')
        self.assertIn('stop-agent my turn', self.w.read('watchdog.log'))
        self.w.add('bf-b-s1', 202)
        self.ok('start', 'bf-b-s1', '--wait')
        self.no(LOCKED, 'owner', 'agent', 'start', '--yes', user='bob')
        self.no(LOCKED, 'owner', 'watchdog', 'resume')                # that would bring half of it back
        self.ok('agent', 'start', 'yours again', '--yes', user='alice')
        self.assertEqual(self.w.read('state/owner.json'), '')

    def test_another_claude_is_not_the_agent(self):
        """A program named claude that is not in the pipeline session has a name of its own."""
        self.w.add('bf-a-s1', 201)
        self.w.start_agent()
        out = self.w.path('second.txt')
        self.w.write('outside/claude', f'#!/bin/bash\n{sys.executable} {BF} start bf-a-s1 --wait --json > {out}; {sys.executable} {BF} owner --json > {out}.you\ntrue\n', 0o755)
        subprocess.run([self.w.path('outside/claude')], env=self.w.env)
        self.assertEqual(json.loads(self.w.read(out))['code'], LOCKED)
        self.assertRegex(json.loads(self.w.read(out + '.you'))['you'], '^claude@.')
        for env, args in (({}, ['--as', 'claude']), ({'BF_OPERATOR': 'claude'}, []), ({}, ['--as', 'Claude'])):
            r = self.w.bf('start', 'bf-a-s1', *args, '--json', user=None, env=env)
            self.assertEqual((r.code, r.error['rule']), (REFUSED, 'owner'), r)
        self.assertEqual(self.w.pwsh(), [])
        self.assertEqual(self.ok('owner', '--json', user='claude').d['you'], 'claude')

    def test_one_state_folder(self):
        """Another settings file cannot bring its own owner record, lock and job list."""
        self.w.add('bf-a-s1', 201)
        self.ok('claim', user='alice')
        c = json.loads(self.w.read('bf.json'))
        self.w.write('bf2.json', json.dumps(c | dict(state=self.w.path('state2'))))
        for cmd in ('start', 'status'):
            self.ok(cmd, 'bf-a-s1', user='bob', env={'BF_CONFIG': self.w.path('bf2.json')}, code=USAGE)
        self.assertEqual(self.w.pwsh(), [])
        self.w.write('home/.config/bluefire/bf.json', json.dumps(dict(state=self.w.path('state2'))))
        self.ok('status', env={'BF_CONFIG': self.w.path('bf2.json')})

    def test_agent_that_vanished_still_holds_it(self):
        """No claude process and nobody stopped it: the watchdog restarts it within minutes."""
        self.w.add('bf-a-s1', 201)
        self.w.write('watchdog/watchdog.py', '')
        self.no(LOCKED, 'owner', 'start', 'bf-a-s1')
        self.w.write('watchdog/PAUSE', '')                            # a plain `touch PAUSE` stops repairs, not the agent
        self.no(LOCKED, 'owner', 'start', 'bf-a-s1')

    def test_claim_of_somebody_while_the_agent_runs(self):
        """Two records disagree: nobody may change anything until one of them lets go."""
        self.w.add('bf-a-s1', 201)
        self.ok('claim', user='alice')
        self.w.start_agent()
        for u in ('alice', 'claude', 'bob'):
            self.no(LOCKED, 'owner', 'start', 'bf-a-s1', user=u)

    def test_take(self):
        self.w.add('bf-a-s1', 201)
        self.w.flag('hold')
        self.ok('start', 'bf-a-s1', user='alice')
        self.no(LOCKED, 'owner', 'claim', '--take', 'gone home', '--yes', user='bob')
        self.w.flag('hold', False)
        self.ok('wait')
        self.no(USAGE, None, 'claim', '--take', 'gone home', user='bob')
        self.no(LOCKED, 'owner', 'claim', user='bob')
        self.ok('claim', '--take', 'gone home', '--yes', user='bob')
        self.assertIn('taken from alice', self.ok('owner', user='bob').out)

    def test_two_at_once(self):
        """Two operators at the same moment: one gets the side."""
        self.w.add('bf-a-s1', 201)
        self.w.add('bf-b-s1', 202)
        ps = [subprocess.Popen([sys.executable, BF, 'start', v, '--as', u], env=self.w.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for v, u in (('bf-a-s1', 'alice'), ('bf-b-s1', 'bob'))]
        self.assertEqual(sorted(p.wait() for p in ps), [DONE, LOCKED])

    def test_unreadable_owner_file(self):
        self.w.add('bf-a-s1', 201)
        for text in ('{', '[]', 'null', '{}', '{"operator": 5}', '{"operator": ""}'):
            self.w.write('state/owner.json', text)
            self.no(CANNOT_CHECK, None, 'start', 'bf-a-s1')

    def test_who_am_i(self):
        r = self.ok('owner', '--json', user=None, env={'BF_OPERATOR': 'carol'})
        self.assertEqual(r.d['you'], 'carol')
        self.assertRegex(self.ok('owner', '--json', user=None, env={'SSH_CONNECTION': '9.9.9.9 1 2 3'}).d['you'], r'@9\.9\.9\.9$|^claude@|^grok$')
        self.ok('owner', user='a b', code=USAGE)

    def test_watchdog_and_hold(self):
        self.ok('watchdog', 'pause')
        self.assertTrue(os.path.exists(self.w.path('watchdog/PAUSE')))
        self.ok('watchdog', 'resume')
        self.assertFalse(os.path.exists(self.w.path('watchdog/PAUSE')))
        self.ok('hold-slots', 'maintenance', 30)
        self.ok('hold-slots', 'off', '--dry-run')
        self.assertEqual(self.w.read('watchdog.log').strip(), 'hold-slots maintenance 30')

    def test_the_watchdog_belongs_to_who_holds_the_side(self):
        for hold in (self.w.start_agent, lambda: self.ok('claim', user='alice')):
            hold()
            for c in (['watchdog', 'pause'], ['watchdog', 'resume'], ['hold-slots', 'x', 5], ['hold-slots', 'off']):
                self.no(LOCKED, 'owner', *c, user='mallory')
            self.assertEqual((self.w.read('watchdog.log'), os.path.exists(self.w.path('watchdog/PAUSE'))), ('', False))
            os.path.exists(self.w.path('pane')) and os.unlink(self.w.path('pane'))        # the agent is gone


# ---------------------------------------------------------------- the interface
class Interface(Case):
    def test_help_everywhere(self):
        for c in commands.ALL:
            self.assertIn('usage:', self.ok(c, '--help', user=None).out)
        self.assertIn('Exit codes', self.ok(user=None).out)

    ELSEWHERE = {'takeover': 'Remote.test_takeover_dry_run_changes_nothing', 'handback': 'Remote.test_takeover_dry_run_changes_nothing', 'publish': 'Publish.test_tag_first_then_a_plain_push'}

    def test_every_changing_command_has_dry_run(self):
        """--dry-run of every command that changes something: no step, no record, no owner, no history."""
        self.w.add('bf-a-s1', 201)
        self.w.add('bf-b-s1', 202, status='playing', power='running')
        self.w.add('bf-c-s1', 203, scored=True, power='running', scenario=SCENARIOS['windows'][2])
        self.w.write('toolkit/windows/a.ps1', '')
        conf = self.w.write('my.psd1', '@{}')
        cmds = {'scenarios': ['hold-out', SCENARIOS['windows'][1]], 'build': [SCENARIOS['windows'][0]], 'resume': ['bf-a-s1'], 'start': ['bf-a-s1'], 'run': ['bf-b-s1', conf], 'score': ['bf-b-s1'], 'void': ['bf-b-s1', '--reason', 'x'],
                'overlay': ['bf-b-s1', 'a.ps1'], 'reaudit': ['bf-b-s1'], 'coverage': ['--backfill', '2026-01-01'], 'key': ['bf-c-s1'], 'delete': ['bf-c-s1'], 'snapshot': ['bf-a-s1', 'x1'], 'rollback': ['bf-a-s1'], 'power': ['off', 'bf-c-s1'],
                'guest': ['bf-c-s1', conf], 'template': ['new', 'win11'], 'cancel': ['w1'], 'claim': [], 'release': [], 'agent': ['stop', 'x'], 'hold-slots': ['x'], 'watchdog': ['pause'], 'dashboard': ['restart'],
                'update': ['engine', '--platform', 'linux'], 'backup': ['now'], 'note': ['x']}
        self.assertEqual(set(cmds) | set(self.ELSEWHERE), {n for n, c in commands.ALL.items() if c.changes})
        for x in self.ELSEWHERE.values():
            self.assertTrue(hasattr(globals()[x.split('.')[0]], x.split('.')[1]))
        self.w.add('bf-r-s1', 204, scored=True, power='running', scenario=SCENARIOS['windows'][2])
        self.w.flag('hold')
        self.ok('power', 'off', 'bf-r-s1', '--yes')                  # a job to cancel; it goes on until the end of the test
        self.w.set_vm(204, status='stopped')
        self.w.write('backup/backup.ps1', '')
        self.w.config(**json.loads(self.w.read('bf.json')), backup=self.w.path('backup'))
        self.w.program('systemctl', '#!/bin/sh\necho "systemctl $*" >> "$FAKE_WORLD/service.log"\necho LoadState=loaded; echo ActiveState=active\n')
        self.w.program('sudo', '#!/bin/sh\necho "sudo $*" >> "$FAKE_WORLD/sudo.log"\n')
        self.wait_until(lambda: self.ok('jobs', '--json').d['jobs'][-1]['state'] in ('running', 'done'))
        time.sleep(.5)

        def files():
            return {os.path.join(p, f): os.stat(os.path.join(p, f)).st_mtime_ns for p, _, fs in os.walk(self.w.dir) for f in fs if not p.endswith('tmp') and f not in ('side.lock', 'pwsh.log', 'service.log')}
        before = files()
        for c, args in cmds.items():
            if args is not None:
                with self.subTest(c):
                    r = self.ok(c, *args, '--dry-run', '--json', code=USAGE if c == 'resume' else DONE)
                    self.assertTrue(r.d)
                    self.assertEqual(files(), before)
        self.assertEqual((self.w.read('sudo.log'), [x['cmd'] for x in self.w.pwsh() if 'Stop-PveVm 204' not in x['cmd']]), ('', []))

    def test_every_command_speaks_json(self):
        for c in ('status', 'scenarios', 'results', 'limits', 'rules', 'versions', 'doctor', 'history', 'jobs', 'owner', 'agent', 'watchdog', 'template', 'release'):
            r = self.ok(c, '--json', code=self.w.bf(c).code)
            self.assertEqual((r.d['command'], r.d['code'], r.d['ok']), (c, r.code, r.code == 0))
        for c in (['start', 'nothing'], ['nonsense'], ['start'], ['status', '--nonsense']):
            r = self.w.bf(*c, '--json')
            self.assertEqual((r.d['ok'], r.d['code'], bool(r.error['message'])), (False, r.code, True))

    def test_exit_codes_do_not_change(self):
        from bfcli import core
        self.assertEqual([core.OK, core.FAILED, core.USAGE, core.REFUSED, core.LOCKED, core.NOT_FOUND, core.CANNOT_CHECK, core.STILL_RUNNING, core.VOID], list(range(9)))

    def test_config_check(self):
        self.w.add('bf-b-s1', 202, status='playing', power='running')
        bad = self.w.write('bad.psd1', 'BAD')
        self.no(FAILED, None, 'config', 'bf-b-s1', '--check', bad)
        self.no(FAILED, None, 'run', 'bf-b-s1', bad)
        self.no(NOT_FOUND, None, 'run', 'bf-b-s1', self.w.path('none'))
        self.no(USAGE, None, 'run', 'bf-b-s1', '-', stdin='')
        self.assertEqual(os.listdir(self.w.path('state/configs')), [])
        self.assertIn('@{}', self.ok('config', 'bf-b-s1', '--example').out)

    def test_engine(self):
        self.w.add('bf-b-s1', 202, status='playing', power='running')
        self.ok('engine', 'bf-b-s1')
        self.w.flag('engine-gone')
        self.ok('engine', 'bf-b-s1', code=FAILED)

    def test_note(self):
        self.ok('note', 'two', 'words')
        self.assertIn('two words', self.ok('note').out)

    def test_question_at_a_terminal(self):
        """Only the word yes goes on; Enter alone does not."""
        import pty
        self.w.add('bf-a-s1', 201, scored=True)
        for answer, code in (('\n', USAGE), ('y\n', USAGE), ('yes\n', DONE)):
            a, b = pty.openpty()
            p = subprocess.Popen([sys.executable, BF, 'delete', 'bf-a-s1', '--as', 'alice'], env=self.w.env, stdin=b, stdout=b, stderr=b)
            os.write(a, answer.encode())
            self.assertEqual(p.wait(timeout=60), code)
            os.close(a)
            os.close(b)
        self.assertIsNone(self.w.rec('bf-a-s1'))

    def test_wrong_side(self):
        self.ok('status', '--side', 'linux', code=USAGE)
        self.ok('status', '--side', 'windows')


class ConfigLinux(Case):
    side = 'linux'

    def test_config_syntax_is_checked_without_running_it(self):
        self.w.add('bfl-b-s1', 202, status='playing', power='running')
        mark = self.w.path('was-run')
        self.ok('config', 'bfl-b-s1', '--check', self.w.write('a.conf', f'X=$(touch {mark})\n'))
        self.assertFalse(os.path.exists(mark))
        self.no(FAILED, None, 'run', 'bfl-b-s1', self.w.write('b.conf', 'X="open\n'))

    def test_toolkit_branch_on_freebsd(self):
        """pve.json's own branch for FreeBSD wins over the usual one of bf.json, but not over a branch somebody asks for. See also RealScripts."""
        self.w.add('bfl-f-s1', 201, scenario='freebsd15-sample-easy')
        self.w.add('bfl-d-s1', 202)
        self.w.set_pve(cpBranchBsd='main')
        self.w.config(**{**json.loads(self.w.read('bf.json')), 'toolkitBranch': 'usual'})
        for vm, args, want in (('bfl-f-s1', [], None), ('bfl-d-s1', [], 'usual'), ('bfl-f-s1', ['--toolkit', 'asked'], 'asked')):
            self.w.record(vm, status='ready')
            self.ok('start', vm, *args, '--wait')
            env = self.w.pwsh()[-1]['env']
            self.assertEqual((env.get('BFL_CPBRANCH'), env.get('BF_TOOLKITBRANCH')), (want, want))


# ---------------------------------------------------------------- the pages people and agents follow
DOCS = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))), 'docs')


def page(name):
    with open(os.path.join(DOCS, name), encoding='utf-8') as h:
        return h.read()


class Docs(Case):
    side = 'linux'

    def follow(self, text, name):
        """Runs every bf line of a page as it stands there, one after the other, in one shell."""
        s = SCENARIOS['linux'][0]
        lines = [re.sub(r'\s+#.*', '', x) for x in text.splitlines() if x.startswith('bf ')]
        self.w.program('bf', f'#!/bin/sh\nexec {sys.executable} {BF} "$@"\n')
        vm = None
        for x in lines:
            x = x.replace('SCENARIO', s)
            if re.search(r'\bVM\b', x) and not vm:
                vm = self.ok('jobs', '--json').d['jobs'][-1]['vm']
            r = subprocess.run(['bash', '-c', re.sub(r'\bVM\b(?!:)', vm or 'VM', x)], cwd=self.w.dir, env=self.w.env | {'BF_OPERATOR': 'reader'}, capture_output=True, text=True, stdin=subprocess.DEVNULL)
            want = USAGE if name == 'quick' and x.startswith('bf delete') else FAILED if 'coverage' in x else DONE
            self.assertEqual(r.returncode, want, f'{x}\n{r.stdout}{r.stderr}')
        return vm

    def test_quick_start_as_written(self):
        vm = self.follow(page('BF-QUICKSTART.md').split('## A round')[1].split('```')[1], 'quick')
        self.assertEqual(self.w.rows()[-1]['name'], vm)
        self.ok('delete', vm, '--yes', user='reader')                 # it asks at a terminal; here nobody can answer

    def test_agents_page_as_written(self):
        vm = self.follow(page('BF-AGENTS.md').split('## A round, from build to delete')[1].split('```')[1], 'agents')
        self.assertIsNone(self.w.rec(vm))
        self.assertIn('why the two misses happened', self.w.read('round-log.md'))

    def test_every_command_in_the_pages_exists(self):
        p, n = build_parser(), 0
        for f in ('BF-QUICKSTART.md', 'BF-AGENTS.md', 'BF-INVENTORY.md'):
            for x in re.findall(r'`(bf [^`]+)`', page(f)) + re.findall(r'(?m)^(bf [a-z-]+[^#\n]*)', page(f)):
                if '...' in x and '"..."' not in x or x.startswith(('bf COMMAND', 'bf <')) or '--help' in x:
                    continue
                if re.fullmatch(r'bf [a-z-]+', x):                  # only named in a sentence
                    self.assertIn(x[3:], commands.ALL)
                    continue
                m = re.search(r'\b[a-z-]+(\|[a-z-]+)+', x.replace('[', '').replace(']', ''))
                for one in m.group(0).split('|') if m else ['']:
                    y = x.replace(m.group(0), one) if m else x
                    y = re.sub(r' > \S+', '', re.sub(r'\[--kind[^]]*\]|\[--platform[^]]*\]', '', y)).replace('[', '').replace(']', '')
                    y = y.replace('--platform P', '--platform linux').replace('MINUTES', '30')
                    try:
                        a = p.parse_args(shlex.split(y)[1:])
                    except BfError as e:
                        self.fail(f'{f}: {x}: {e.message}')
                    self.assertIn(a.command, commands.ALL)
                    n += 1
        self.assertGreater(n, 100)
        named = set(re.findall(r'`bf ([a-z-]+)', page('BF-INVENTORY.md')))
        self.assertEqual(set(commands.ALL) - named, set(), 'not in the inventory')


# ---------------------------------------------------------------- another machine
class Remote(unittest.TestCase):
    """A machine that forwards: two made-up controllers behind a fake ssh, and a fake crew."""
    def setUp(self):
        self.win, self.lin = World('windows'), World('linux')
        self.dir = tempfile.mkdtemp(prefix='bf-remote-')
        for w in (self.win, self.lin):
            self.addCleanup(w.close)
        self.addCleanup(shutil.rmtree, self.dir, True)
        worlds = {'win-host': self.win, 'lin-host': self.lin}
        self.program('ssh', f'''#!{sys.executable}
import json, os, subprocess, sys
a = sys.argv[1:]
while a[0] == '-o': a = a[2:]
D = {self.dir!r} + '/'
open(D + 'ssh.log', 'a').write(json.dumps(a) + '\\n')
if os.path.exists(D + 'down-' + a[0]): sys.exit(255)
env = json.load(open(D + a[0]))
lose, cut, no = D + 'lose-' + a[0], D + 'cut-' + a[0], D + 'no-' + a[0]
if os.path.exists(no) and open(no).read() in a[1]: sys.exit(255)
if os.path.exists(cut):                             # the line drops while the command is running over there
    os.unlink(cut); r, w = os.pipe()
    subprocess.Popen(['sh', '-c', a[1]], env=env, stdout=w, stderr=w, start_new_session=True); os.close(w); __import__('time').sleep(.7); sys.exit(255)
if os.path.exists(lose) and int(open(lose).read()): # the command ran, its answer is lost
    n = int(open(lose).read()) - 1; open(lose, 'w').write(str(n))
    subprocess.call(['sh', '-c', a[1]], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); sys.exit(255)
sys.exit(subprocess.call(['sh', '-c', a[1]], env=env))
''')
        self.program('crew', f'''#!/bin/sh
echo "$*" >> {self.dir}/crew.log
o=$(cat {self.dir}/owner)
die() {{ echo "crew: $*" >&2; exit 1; }}
case "$1 $2" in
"owner --is") [ "$o" = "$3" ]; exit ;;
"takeover "*) [ "$o" = grok ] && die "grok already owns the pipeline" ;;
"handback "*) [ "$o" = claude ] && die "claude already owns the pipeline" ;;
esac
case "$1 $2" in
"takeover --check") echo "nothing in the way" ;;
"takeover "*) echo grok > {self.dir}/owner ;;
"handback "*) echo claude > {self.dir}/owner ;;
"owner ") echo "$o"; echo "hand-back note: {self.dir}/note.md" ;;
esac
''')
        self.write('owner', 'claude\n')
        self.write('note.md', 'one round is\nnot finished')
        for h, w in worlds.items():
            self.write(h, json.dumps(w.env))
        self.write('bf.json', json.dumps(dict(remotes=dict(windows=dict(ssh='win-host'), linux=dict(ssh='lin-host')), remoteBf=f'{sys.executable} {BF}', crew=self.dir + '/crew', state=self.dir + '/state')))

    def write(self, name, text, mode=0o644):
        p = os.path.join(self.dir, name)
        with open(p, 'w') as h:
            h.write(text)
        os.chmod(p, mode)
        return p

    def program(self, name, text):
        self.write(name, text, 0o755)

    def env(self):
        return {**self.win.env, 'BF_CONFIG': self.dir + '/bf.json', 'PATH': self.dir + os.pathsep + os.environ['PATH'], 'HOME': self.dir}

    def bf(self, *args, user='alice', code=DONE, **kw):
        w = type('W', (), dict(env=self.env(), bf=World.bf))()
        r = w.bf(*args, user=user, **kw)
        self.assertEqual(r.code, code, f'bf {args}: {r}')
        self.assertNotIn(SECRET, r.text)
        return r

    def built(self, w):
        return sorted(f[:-5] for f in os.listdir(w.path('checkout/lab/proxmox/vms')))

    def test_a_lost_answer_never_runs_a_step_twice(self):
        """The connection drops after the command ran: bf asks again, and the controller answers without running it again."""
        s = SCENARIOS['windows'][0]
        self.write('lose-win-host', '1')
        r = self.bf('build', s, '--wait', '--json')
        self.assertEqual(self.built(self.win), [r.d['job']['vm']])
        self.write('lose-win-host', '99')                            # and when no answer comes at all
        r = self.bf('build', s, '--wait', '--json', code=FAILED)
        self.assertIn('unknown whether it started', r.error['message'])
        self.assertIn('bf jobs', r.error['hint'])
        self.assertEqual(len(self.built(self.win)), 2)
        self.write('lose-win-host', '0')
        r = self.bf('build', s, '--wait', '--json')                   # what a careful operator does: the very same command
        self.assertEqual(len(self.built(self.win)), 2)
        self.assertIn(r.d['job']['vm'], self.built(self.win))
        self.assertIn('did not run again', r.err)
        self.bf('build', s, '--wait')                                # answered: from here on it is a new command
        self.assertEqual(len(self.built(self.win)), 3)
        self.assertEqual(len([x for x in self.win.read('state/history.ndjson').splitlines() if 'build' in x]), 3)

    def test_connection_lost_while_it_runs(self):
        self.win.flag('hold')
        self.write('cut-win-host', '')
        p = subprocess.Popen([sys.executable, BF, 'build', SCENARIOS['windows'][0], '--wait', '--json', '--as', 'alice'], env=self.env(), stdout=subprocess.PIPE, text=True)
        time.sleep(5)
        self.win.flag('hold', False)
        d = json.loads(p.communicate(timeout=60)[0])
        self.assertEqual((p.returncode, d['job']['state'], self.built(self.win)), (DONE, 'done', [d['job']['vm']]))

    def test_no_connection_at_all(self):
        self.write('down-win-host', '')
        self.bf('build', SCENARIOS['windows'][0], code=FAILED)          # nobody can know here that nothing ran
        self.bf('build', SCENARIOS['windows'][0], '--dry-run', code=CANNOT_CHECK)
        self.bf('status', '--side', 'windows', code=CANNOT_CHECK)
        self.assertEqual(self.win.jobs(), 0)

    def test_request_ids(self):
        rid = 'a' * 32
        self.win.add('bf-a-s1', 201)
        self.assertEqual(self.win.bf('start', 'bf-a-s1', '--wait', '--request', rid).code, DONE)
        self.assertEqual(self.win.bf('start', 'bf-a-s1', '--wait', '--request', rid).code, DONE)          # not "already in a round"
        self.assertEqual(self.win.jobs(), 1)
        self.assertEqual(self.win.bf('power', 'off', 'bf-a-s1', '--yes', '--request', rid).code, USAGE)     # one id, one command
        self.assertEqual(self.win.bf('start', 'bf-a-s1', '--wait', '--request', rid, user='bob').code, USAGE)
        self.assertEqual(self.win.bf('claim', '--request', '../x').code, USAGE)
        refused = [self.win.bf('delete', 'bf-a-s1', '--yes', '--request', 'b' * 32).code for _ in range(2)]
        self.assertEqual(refused, [REFUSED, REFUSED])                # a refusal is an answer too
        self.assertNotIn('--request', self.win.bf('start', '--help').out)

    def test_the_agents_name_does_not_travel(self):
        """A Claude on another machine is not the pipeline's agent."""
        self.win.add('bf-a-s1', 201)
        self.win.start_agent()
        self.program('claude', f'#!/bin/bash\n{sys.executable} {BF} start bf-a-s1 --json > {self.dir}/said\ntrue\n')
        subprocess.run([self.dir + '/claude'], env=self.env())
        self.assertEqual(json.load(open(self.dir + '/said'))['code'], LOCKED)
        self.bf('start', 'bf-a-s1', user='claude', code=LOCKED)
        self.assertRegex(self.bf('owner', '--side', 'windows', '--json', user='claude').d['you'], '^claude@.')
        self.assertEqual(self.win.pwsh(), [])

    def test_a_note_with_the_name_of_the_config(self):
        self.lin.add('bfl-a-s1', 201)
        self.bf('start', 'bfl-a-s1', '--wait')
        self.write('my.conf', 'MINE=1\n')
        self.lin.write('home/my.conf', 'THEIRS=1\n')
        for i, args in enumerate((['bfl-a-s1', 'my.conf', '--note=my.conf'], ['--note', 'my.conf', 'bfl-a-s1', 'my.conf'])):
            r = subprocess.run([sys.executable, BF, 'run', *args, '--wait', '--json', '--as', 'alice'], cwd=self.dir, env=self.env(), capture_output=True, text=True, stdin=subprocess.DEVNULL)
            self.assertEqual((r.returncode, json.loads(r.stdout)['job']['result']['note']), (DONE, 'my.conf'), r.stdout + r.stderr)
            self.bf('start', 'bfl-a-s1', '--wait')
        self.assertEqual({self.lin.read('state/configs/' + f) for f in os.listdir(self.lin.path('state/configs'))}, {'MINE=1\n'})

    def test_text_after_two_dashes(self):
        r = subprocess.run([sys.executable, BF, '--as', 'alice', 'note', '--side', 'windows', '--', 'use', '--as', 'you', 'like'], env=self.env(), capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, DONE, r.stderr)
        self.assertRegex(self.win.read('round-log.md'), r'alice.*use --as you like\n')

    def test_a_test_job_of_this_machine(self):
        self.program('bash', '#!/bin/sh\necho "creds=${PVE_TOKEN_SECRET:-none}"\n')
        self.bf('test', '--only', 'none', '--wait')
        self.assertIn('creds=none', self.bf('logs', 'x1').out)
        self.bf('wait', 'x1')
        self.assertIn('x1', self.bf('jobs').out)
        self.assertEqual(self.bf('jobs', '--json').d['sides']['here']['jobs'][0]['id'], 'x1')
        self.assertIn('ended already', self.bf('cancel', 'x1', '--yes').out)

    def test_reading_asks_both_sides(self):
        d = self.bf('scenarios', '--json').d['sides']
        self.assertEqual((len(d['windows']['scenarios']), len(d['linux']['scenarios'])), (3, 3))
        self.write('down-win-host', '')
        r = self.bf('status', '--json', code=CANNOT_CHECK)
        self.assertEqual((r.d['sides']['windows']['ok'], r.d['sides']['linux']['ok']), (False, True))

    def test_the_name_says_the_side(self):
        self.lin.add('bfl-a-s1', 201)
        self.bf('start', 'bfl-a-s1', '--wait')
        self.assertEqual(self.lin.rec('bfl-a-s1')['status'], 'playing')
        conf = self.write('mine.conf', 'NOTE="it\'s mine"\n')
        r = self.bf('run', 'bfl-a-s1', conf, '--note', "a 'quoted' note; id", '--wait', '--json')
        self.assertEqual(r.d['job']['result']['note'], "a 'quoted' note; id")
        kept = [f for f in os.listdir(self.lin.path('state/configs'))]
        self.assertEqual(self.lin.read('state/configs/' + kept[0]), 'NOTE="it\'s mine"\n')
        self.assertEqual(self.lin.pwsh()[-1]['env']['BF_NOTE'], "a 'quoted' note; id")
        self.assertEqual(json.loads(self.lin.read('state/owner.json'))['operator'], 'alice')
        self.bf('release', code=USAGE)                                # which side?
        self.bf('release', '--side', 'linux')
        self.assertEqual(self.win.pwsh(), [])

    def test_rules_hold_through_ssh(self):
        self.win.add('bf-p-s1', 137, scored=True)
        r = self.bf('delete', 'bf-p-s1', '--yes', '--json', code=REFUSED)
        self.assertEqual(r.error['rule'], 'protected')
        self.bf('delete', "bf-x'; touch /tmp/x; '", '--side', 'windows', '--yes', code=USAGE)

    def test_grok_needs_crew(self):
        self.win.add('bf-a-s1', 201)
        r = self.bf('start', 'bf-a-s1', '--json', user='grok', code=LOCKED)
        self.assertEqual(r.error['rule'], 'owner')
        self.bf('status', user='grok')
        self.write('owner', 'grok\n')
        self.bf('start', 'bf-a-s1', '--wait', user='grok')
        self.program('crew', '#!/bin/sh\nexit 3\n')
        self.bf('power', 'off', 'bf-a-s1', '--yes', user='grok', code=CANNOT_CHECK)

    def test_takeover_and_handback(self):
        for w in (self.win, self.lin):
            w.write('watchdog/watchdog.py', '')
            w.start_agent()
        self.win.add('bf-a-s1', 201)
        self.bf('takeover', '--reason', 'test', '--dry-run')
        self.bf('takeover', '--reason', 'test', code=USAGE)
        self.assertEqual(open(self.dir + '/owner').read(), 'claude\n')
        self.bf('takeover', '--reason', 'test', '--yes')
        self.assertEqual([json.loads(w.read('state/owner.json'))['operator'] for w in (self.win, self.lin)], ['grok', 'grok'])
        self.assertIn('stop-agent Grok takes over: test', self.lin.read('watchdog.log'))
        self.win.flag('hold')
        self.bf('start', 'bf-a-s1', user='grok')
        self.bf('handback', '--reason', 'done', '--yes', code=LOCKED)  # its job still runs
        self.assertEqual(open(self.dir + '/owner').read(), 'grok\n')
        self.win.flag('hold', False)
        self.bf('wait', 'bf-a-s1')
        self.bf('handback', '--reason', 'done', '--yes')
        self.assertEqual(open(self.dir + '/owner').read(), 'claude\n')
        for w in (self.win, self.lin):
            self.assertEqual(w.read('state/owner.json'), '')
            self.assertIn('one round is not finished', w.read('watchdog.log'))

    def agents(self):
        for w in (self.win, self.lin):
            w.write('watchdog/watchdog.py', '')
            w.start_agent()

    def crew_owner(self):
        return open(self.dir + '/owner').read().strip()

    def changed(self):
        return [bool(w.read('watchdog.log') or w.read('state/owner.json') or w.read('state/history.ndjson')) for w in (self.win, self.lin)]

    def test_takeover_dry_run_changes_nothing(self):
        self.agents()
        for c in ('takeover', 'handback'):
            self.assertIn('would run', self.bf(c, '--reason', 'test', '--dry-run').out)
        self.bf('takeover', '--reason', 'test', '--check')
        self.assertEqual((self.crew_owner(), self.changed()), ('claude', [False, False]))
        self.assertNotRegex(open(self.dir + '/crew.log').read(), r'(?m)^(takeover (?!--check)|handback)')

    def test_takeover_goes_on_after_a_lost_connection(self):
        """The Linux controller drops away at the last step. The same command finishes it, and crew is not asked twice."""
        self.agents()
        self.write('no-lin-host', ' claim ')
        r = self.bf('takeover', '--reason', 't', '--yes', '--json', code=FAILED)
        self.assertIn('crew has grok as the owner', r.error['message'])
        self.assertEqual((self.crew_owner(), self.lin.read('state/owner.json')), ('grok', ''))
        os.unlink(self.dir + '/no-lin-host')
        self.bf('takeover', '--reason', 't', '--check')
        self.bf('takeover', '--reason', 't', '--yes')
        self.assertEqual([json.loads(w.read('state/owner.json'))['operator'] for w in (self.win, self.lin)], ['grok', 'grok'])
        self.write('no-lin-host', ' start ')                          # and the way back
        self.bf('handback', '--reason', 't', '--yes', code=FAILED)
        self.assertEqual(self.crew_owner(), 'claude')
        os.unlink(self.dir + '/no-lin-host')
        self.bf('handback', '--reason', 't', '--yes')
        self.assertIn('start-agent', self.lin.read('watchdog.log'))

    def test_takeover_sees_who_holds_a_side(self):
        self.lin.bf('claim', user='bob')
        for a in (['--check'], ['--dry-run'], ['--yes']):
            r = self.bf('takeover', '--reason', 't', *a, '--json', code=LOCKED)
            self.assertIn('bob', r.error['message'])
        self.assertEqual((self.crew_owner(), self.win.read('watchdog.log')), ('claude', ''))

    def test_controller_without_bf(self):
        d = json.loads(open(self.dir + '/bf.json').read())
        self.write('bf.json', json.dumps(d | dict(remoteBf='/nowhere/bf')))
        self.assertIn('not installed', self.bf('status', '--side', 'linux', code=CANNOT_CHECK).err)


# ---------------------------------------------------------------- publishing
class Publish(unittest.TestCase):
    QUESTION = 'What is the full name of the user account that was added to the backup operators group last week?'

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='bf-publish-')
        self.addCleanup(shutil.rmtree, self.d, True)
        self.env = {**os.environ, 'HOME': self.d, 'BF_CONFIG': self.d + '/bf.json', 'GIT_CONFIG_GLOBAL': self.d + '/gitconfig', 'GIT_CONFIG_NOSYSTEM': '1', 'PVE_TOKEN_SECRET': 'not-a-sekret-of-this-host'}
        self.file('gitconfig', '[user]\nname = t\nemail = t@example.org\n[init]\ndefaultBranch = main\n[advice]\ndetachedHead = false\n')
        self.file('bf.json', json.dumps(dict(side='linux', blind=self.d + '/blind', checkout=self.d + '/none')))
        self.file('blind/scenarios/debian12-zebrafish-hard.yaml', 'title: x\nusers:\n  - somebody\n')
        self.file('blind/scenarios/winserver2022-quokka-hard.yaml', f'title: y\nshares:\n  - somewhere\nforensics:\n  - question: "{self.QUESTION}"\n    answer: 4\n')
        self.git('init', '-q', '--bare', 'remote.git', cwd=self.d)
        self.git('init', '-q', 'repo', cwd=self.d)
        self.file('repo/README.md', 'hello\n')
        self.file('repo/scenarios/debian12-public-easy.yaml', 'x: 1\n')
        self.commit('first')
        self.git('remote', 'add', 'origin', self.d + '/remote.git')
        self.git('push', '-q', 'origin', 'main')
        self.old = self.git('rev-parse', 'HEAD')

    def file(self, p, text):
        p = os.path.join(self.d, p)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as h:
            h.write(text if isinstance(text, bytes) else text.encode())

    def git(self, *a, cwd=None):
        return subprocess.run(['git', *a], cwd=cwd or self.d + '/repo', env=self.env, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, msg):
        self.git('add', '-A', '-f')
        self.git('commit', '-q', '-m', msg)

    def refused(self, what, files=None, msg='Add something', then=None):
        """A branch with one commit that has these files is refused, for this reason and without quoting it."""
        self.git('checkout', '-q', '-f', '-B', 'work', self.old)
        for f, text in (files or {'a.txt': 'x\n'}).items():
            self.file('repo/' + f, text)
        self.commit(msg)
        if then:
            then()
        out = self.bf('--yes', code=REFUSED)
        self.assertIn(what, out)
        self.assertNotIn('sekret', out)
        self.assertNotIn('ghp_', out)
        self.untouched()
        return out

    def bf(self, *args, code):
        r = subprocess.run([sys.executable, BF, 'publish', self.d + '/repo', *args, '--as', 'alice'], env=self.env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        return r.stdout + r.stderr

    def refs(self):
        return {x.split('\t')[1]: x.split('\t')[0] for x in self.git('ls-remote', 'origin').splitlines()}

    def untouched(self):
        self.assertEqual({k: v for k, v in self.refs().items() if k != 'HEAD'}, {'refs/heads/main': self.old})

    def test_tag_first_then_a_plain_push(self):
        self.file('repo/a.txt', 'fine\n')
        self.commit('Add a file')
        self.bf('--dry-run', code=DONE)
        self.untouched()
        self.bf(code=USAGE)                                           # --yes is missing
        self.untouched()
        self.file('remote.git/hooks/update', '#!/bin/sh\necho "$1 $2" >> "$GIT_DIR/order"\n')
        os.chmod(self.d + '/remote.git/hooks/update', 0o755)
        self.bf('--yes', code=DONE)
        r = self.refs()
        self.assertEqual(r['refs/heads/main'], self.git('rev-parse', 'HEAD'))
        tag = [k for k in r if k.startswith('refs/tags/')]
        self.assertRegex(tag[0], r'^refs/tags/archive/\d{4}-\d\d-\d\d-' + self.old[:7] + '$')
        self.assertEqual(r[tag[0]], self.old)
        order = open(self.d + '/remote.git/order').read().splitlines()
        self.assertTrue(order[0].startswith('refs/tags/archive/') and order[1].startswith('refs/heads/main'), order)

    def test_tag_refused_means_no_push(self):
        self.file('repo/a.txt', 'fine\n')
        self.commit('Add a file')
        self.file('remote.git/hooks/update', '#!/bin/sh\ncase $1 in refs/tags/*) exit 1;; esac\n')
        os.chmod(self.d + '/remote.git/hooks/update', 0o755)
        self.bf('--yes', code=FAILED)
        self.untouched()

    def test_never_a_force_push(self):
        self.git('checkout', '-q', '--orphan', 'other')
        self.commit('Another history')
        self.bf('--yes', code=REFUSED)
        self.untouched()
        for a in (['--force'], ['--ref', '+HEAD'], ['--ref', '--force'], ['--onto', '+main'], ['--onto', 'main:x']):
            self.bf(*a, '--yes', code=USAGE)
        self.untouched()
        src = open(publish.__file__).read() + open(sys.modules['bfcli.care'].__file__).read()
        self.assertNotRegex(src, r"'push'[^\n]*(force|'\+|f'\+|--delete|--mirror)")

    def test_behind_main_needs_merge(self):
        self.git('checkout', '-q', '-b', 'work')
        self.file('repo/work.txt', 'work\n')
        self.commit('Work')
        self.git('checkout', '-q', 'main')
        self.file('repo/main.txt', 'main\n')
        self.commit('Main went on')
        self.git('push', '-q', 'origin', 'main')
        self.old = self.git('rev-parse', 'main')
        self.git('checkout', '-q', 'work')
        self.bf('--yes', code=REFUSED)
        self.untouched()
        self.bf('--merge', '--yes', code=DONE)
        self.assertEqual(self.git('rev-parse', self.refs()['refs/heads/main'] + '^1'), self.old)
        self.assertEqual(self.git('worktree', 'list').count('\n'), 0)

    def test_what_must_not_become_public(self):
        """Each in its own commit, then removed again by a second commit: it would still be public."""
        files = ['lab/practice-vms.json', 'lab/proxmox/results.ndjson', 'installers/x.txt', 'dist/linux/bluefire', 'coach-keys/a.html', 'lab/proxmox/rounds/r/readme.txt', 'lab/proxmox/vms/bf-a-s1.json', 'lab/proxmox/pve.json',
                 'configs/bf-a-s1.conf', 'lab/proxmox/held-out.txt', 'sub/pve.env', 'home/id_ed25519', 'bf.json',
                 '.credentials.json', 'id_ecdsa', 'server.key', '.env.local', 'results.ndjson.bak', 'results.csv', 'Rounds.old/x.txt', 'lab/proxmox/rounds-old/r/debug.html', 'lab/proxmox/state/jobs/w1/private', 'audit-coverage.json', 'debug.html',
                 'pve.json.bak', 'pve.env.bak', 'vms-old/bf-a.json', 'owner.db', 'crew.db', 'tplkey.html', 'x.key.html.txt', 'auth.json.old', 'PVE-LINUX.JSON', 'bin/x.txt', 'cp-log.txt', 'a.swp', 'notes.txt~']
        texts = {'the name of a blind scenario': 'see debian12-zebrafish-hard', 'the name of a blind': 'played bfl-debian12-zebrafish-s12 today', 'the text of a blind scenario': 'title: x\n\nusers:\n  - somebody\n',
                 'private key': '-----BEGIN OPENSSH ' + 'PRIVATE KEY-----', 'Proxmox token': 'me@pve!tok=' + '0' * 8 + '-1111-2222-3333-' + '4' * 12, 'GitHub token': 'ghp_' + 'a' * 36, 'AI service key': 'xai-' + 'b' * 40,
                 'a secret written out': 'PVE_TOKEN_' + 'SECRET="abcdef123456"', 'the value of PVE_TOKEN_SECRET': 'x not-a-sekret-of-this-host y'}
        for what, name, text in [('', f, 'x\n') for f in files] + [(k, f'doc{i}.txt', v + '\n') for i, (k, v) in enumerate(texts.items())] + [('the name of a blind', 'notes/debian12-zebrafish.txt', 'x\n')]:
            with self.subTest(what or name):
                out = self.refused(what or name, {name: text}, then=lambda: (self.git('rm', '-q', name), self.git('commit', '-q', '-m', 'Remove it again')))
                self.assertNotIn('zebrafish', out.replace('notes/debian12-zebrafish.txt', ''))

    GH = 'ghp_' + 'a' * 36

    def test_what_a_text_file_can_hide(self):
        """A lone carriage return, UTF-16 as Windows PowerShell writes it, another encoding, a diff attribute, an odd git setting."""
        three = f'{self.GH} debian12-zebrafish-hard not-a-sekret-of-this-host'
        out = self.refused('GitHub token', {'doc.txt': f'progress 1%\r{three}\n'})
        self.assertIn('the name of a blind scenario', out)
        self.assertIn('the value of PVE_TOKEN_SECRET', out)
        self.refused('not plain text', {'doc.txt': ('\ufeff' + three).encode('utf-16-le')})
        self.refused('not plain text', {'doc.txt': three.encode('utf-16-le')})
        self.refused('not UTF-8', {'doc.txt': b'caf\xe9\n'})
        self.refused('GitHub token', {'doc.txt': self.GH, '.gitattributes': 'doc.txt binary -diff\n'})
        for k, v in (('diff.noprefix', 'true'), ('color.ui', 'always'), ('log.showSignature', 'true'), ('core.quotePath', 'true')):
            self.git('config', k, v)
        self.refused('GitHub token', {'d\u00f6c.txt': self.GH})
        self.refused('control characters', {'a\nb.txt': 'x\n'})

    def test_binaries(self):
        import io
        import zipfile
        z = io.BytesIO()
        with zipfile.ZipFile(z, 'w') as h:
            h.writestr('rounds/bf-a/debug.html', 'x')
        self.refused('an archive', {'backup.zip': z.getvalue()})
        for name, data in (('picture.png', z.getvalue()), ('tool', b'\x7fELF' + b'x' * 50), ('x.dat', b'MZ' + b'x' * 50), ('y.dat', b'a\0b')):
            self.refused('cannot be checked', {name: data})
        self.refused('an archive', {'setup.exe': 'text\n'})
        self.git('checkout', '-q', '-f', '-B', 'work', self.old)
        self.file('repo/internal/checks/assets/noop.exe', b'MZ\0\0')     # the short list in rules.py
        self.commit('Update the empty program')
        self.bf('--dry-run', code=DONE)

    def test_history_as_it_is(self):
        """A replace ref shows git another history than the one a push sends; a submodule and a shallow clone cannot be read."""
        def hide():
            bad = self.git('rev-parse', 'HEAD')
            self.git('replace', bad, self.git('commit-tree', self.old + '^{tree}', '-p', self.old, '-m', 'fine'))
        self.refused('GitHub token', {'doc.txt': self.GH + '\n'}, then=hide)
        self.refused('GitHub token', {'doc.txt': self.GH + '\n'}, then=lambda: self.file('repo/.git/info/grafts', self.git('rev-parse', 'HEAD') + '\n'))
        os.unlink(self.d + '/repo/.git/info/grafts')
        self.refused('a submodule', then=lambda: (self.git('update-index', '--add', '--cacheinfo', f'160000,{self.old},sub'), self.git('commit', '-q', '-m', 'Sub')))
        self.git('config', 'remote.origin.pushurl', self.d + '/elsewhere.git')
        self.bf('--yes', code=USAGE)

    def test_only_what_it_says_is_pushed(self):
        self.git('config', 'push.followTags', 'true')
        self.git('tag', '-a', '-m', 'private', 'mytag', self.old)
        self.file('repo/a.txt', 'fine\n')
        self.commit('Add a file')
        self.bf('--yes', code=DONE)
        self.assertEqual([k for k in self.refs() if 'mytag' in k], [])

    def test_blind_scenarios_in_disguise(self):
        for name in ('x_debian12-zebrafish-hard', 'old-debian12-zebrafish-hard', 'debian12_zebrafish_hard', 'debian12.zebrafish', 'DEBIAN12-Zebrafish', 'bf-quokka-s12', 'winserver2022-quokka'):
            self.refused('the name of a blind scenario', {'a.txt': f'see {name}\n'})
        self.refused('the name of a blind scenario', {'docs/zz-debian12_zebrafish.md': 'x\n'})
        self.refused('the text of a blind scenario', {'scenarios/debian12-fish-hard.yaml': 'title: x\nusers:\n  - somebody\n# more\n'})
        self.refused('the text of a blind scenario', {'notes.txt': 'users:\n- somebody\nfoo\ntitle: x\n'})

    def test_blind_names_of_both_sides(self):
        self.file('repo/a.txt', 'played winserver2022-quokka-hard\n')
        self.commit('Add a file')
        os.unlink(self.d + '/blind/scenarios/winserver2022-quokka-hard.yaml')
        self.assertIn('windows side', self.bf('--yes', code=CANNOT_CHECK))
        self.file('w/winserver2022-quokka-hard.yaml', 'x: 1\n')
        self.bf('--yes', '--blind-names', self.d + '/w', code=REFUSED)
        os.unlink(self.d + '/blind/scenarios/debian12-zebrafish-hard.yaml')
        self.assertIn('linux side', self.bf('--yes', '--blind-names', self.d + '/w', code=CANNOT_CHECK))
        self.untouched()

    AI = ('Clau' + 'de', 'Gr' + 'ok', 'Chat' + 'GPT')

    def test_ai_credit(self):
        c, g, gpt = self.AI
        for m in (f'Co-Authored-By: {c} <noreply@' + 'anthropic.com>', f'Co-authored-by: {c} Code <x@y.z>', f'Co-authored-by: {gpt} <a@b.c>', f'Co-authored-by: {g} <x@x' + '.ai>', f'Generated-by: {g}', f'Assisted-by: {c}',
                  f'{c}-Session: https://example.org/1', 'See https://' + 'claude.ai/code/session_01', f'Written by {c}', f'Made with {c} Code', f'Signed-off-by: {c} <a@b.c>', f'Generated with [{c} Code](https://example.org)'):
            with self.subTest(m):
                self.refused('credits an AI tool', msg='Fix it\n\n' + m)
                self.refused('credits an AI tool', {'docs/a.md': f'# Title\n\n{m}\n'})
        self.refused('credits an AI tool', msg=f'Fix it, made with {c}')
        for k in ('AUTHOR', 'COMMITTER'):
            self.env[f'GIT_{k}_NAME'] = c
            self.refused('an AI tool')
            self.env[f'GIT_{k}_NAME'] = 't'
        self.git('checkout', '-q', '-f', '-B', 'work', self.old)
        self.file(f'repo/{c.upper()}.md', f'# For {c} and {g}\n\nRead AGENTS.md. The {c} agent on a controller holds its side; {g} takes over with a hand-back note.\nSessions are kept by {c} Code.\n')
        self.commit(f'Say how {c} and {g} hand over')                  # naming them is no credit
        self.bf('--dry-run', code=DONE)

    def test_secrets_with_spaces_and_capitals(self):
        for t in ('{"coachDebug' + 'Passphrase": "Correct Horse Battery"}', 'student' + 'Password=ABCDEFGHIJ', 'coachDebug' + "Passphrase = 'Correct Horse Battery'"):
            self.refused('a secret written out', {'a.json': t + '\n'})

    def test_toolkit_texts_are_compared_with_the_questions(self):
        self.file('repo/run-all.sh', '#!/bin/sh\n')
        self.commit('A toolkit')
        self.git('push', '-q', 'origin', 'main')
        self.old = self.git('rev-parse', 'HEAD')
        near = 'What is the full name of the account that was added to the "backup operators" group?'.replace('"', '')
        out = self.refused('quokka', {'lib/audit.sh': f'#!/bin/sh\n# x\necho "{near}"\n'})
        self.assertRegex(out, r'lib/audit\.sh:3: 0\.[6-9]\d like a question of winserver2022-quokka-hard')
        self.assertNotIn('backup operators', out)
        self.git('checkout', '-q', '-f', '-B', 'work', self.old)
        self.file('repo/lib/audit.sh', '#!/bin/sh\necho "This text is long enough to be compared but it asks about nothing at all"\n')
        self.commit('Add a text')
        self.assertIn('none at 0.6 or above', self.bf('--dry-run', code=DONE))
        self.file('blind/scenarios/winserver2022-quokka-hard.yaml', 'x: 1\n')
        self.bf('--yes', code=CANNOT_CHECK)                           # no question to compare with
        self.untouched()

    def test_lost_after_the_tag(self):
        """The tag is there, main could not be pushed: something was changed, so never one of the codes 2 to 6."""
        self.file('repo/a.txt', 'fine\n')
        self.commit('Add a file')
        self.file('remote.git/hooks/post-receive', '#!/bin/sh\nread a b c; case $c in refs/tags/*) git update-ref refs/heads/main $(git commit-tree -p main -m Else "main^{tree}");; esac\n')
        os.chmod(self.d + '/remote.git/hooks/post-receive', 0o755)
        self.assertIn('is on origin', self.bf('--yes', code=FAILED))

    def test_messages(self):
        self.refused('the name of a blind scenario', msg='Fix debian12-zebrafish-hard')
        self.refused('GitHub token', msg='Fix ' + self.GH)

    def test_forbidden_file_brought_by_a_merge(self):
        self.git('checkout', '-q', '-b', 'side')
        self.file('repo/dist/x', 'x\n')
        self.commit('Side')
        self.git('checkout', '-q', '-b', 'work', self.old)
        self.file('repo/b.txt', 'b\n')
        self.commit('Work')
        self.git('merge', '-q', '--no-ff', '-m', 'Merge side', 'side')
        self.assertIn('dist/x', self.bf('--yes', code=REFUSED))
        self.untouched()

    def test_no_blind_names_no_publishing(self):
        shutil.rmtree(self.d + '/blind')
        self.file('repo/a.txt', 'fine\n')
        self.commit('Add a file')
        self.bf('--yes', code=CANNOT_CHECK)
        self.file('elsewhere/debian12-zebrafish-hard.yaml', 'x\n')
        self.file('elsewhere/winserver2022-quokka-hard.yaml', 'x\n')
        self.bf('--blind-names', self.d + '/elsewhere', '--dry-run', code=DONE)
        self.untouched()

    def test_theme_word_is_only_a_warning(self):
        self.file('repo/a.txt', 'a zebrafish is a fish\n')
        self.commit('Add a file')
        self.assertIn('look at', self.bf('--dry-run', code=DONE))

    def test_main_moves_meanwhile(self):
        self.file('repo/a.txt', 'fine\n')
        self.commit('Add a file')
        plan = dict(repo=self.d + '/repo', remote='origin', branch='main', old=self.old, new=self.git('rev-parse', 'HEAD'), tag='archive/t', tagExists=False)
        self.git('clone', '-q', self.d + '/remote.git', 'other', cwd=self.d)
        self.git('commit', '-q', '--allow-empty', '-m', 'Somebody else', cwd=self.d + '/other')
        self.git('push', '-q', 'origin', 'main', cwd=self.d + '/other')
        theirs = self.refs()['refs/heads/main']
        with self.assertRaises(BfError):
            publish.execute(plan)
        self.assertEqual(self.refs()['refs/heads/main'], theirs)

    def test_this_repository_has_none_of_them(self):
        """The patterns do not match what is public already, apart from the examples."""
        top = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
        r = subprocess.run(['git', 'ls-files'], cwd=top, capture_output=True, text=True)
        if r.returncode or not r.stdout:
            self.skipTest('not a git checkout')
        blind_, bad = publish.BlindSet([], set()), []
        for f in r.stdout.splitlines():
            with open(os.path.join(top, f), 'rb') as h:
                data = h.read()
            why = rules.private_name(f) or rules.not_text(f, data)
            text = data.decode('utf-8', 'replace')
            if not why and rules.credits_ai(text):
                why = 'credits an AI tool'
            why = why or publish.check_text(f, text, blind_, {})[0]
            if why:
                bad.append((f, why))
        self.assertEqual(bad, [])


# ---------------------------------------------------------------- updates
class Update(Case):
    def setUp(self):
        super().setUp()
        c = self.w.path('checkout')
        self.w.env.update(GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.org', GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.org')
        self.git('init', '-q', '--bare', '-b', 'main', self.w.path('remote.git'))
        self.git('init', '-q', '-b', 'main', c)
        self.w.write('checkout/f.txt', '1')
        self.git('-C', c, 'add', 'f.txt')
        self.git('-C', c, 'commit', '-qm', 'one')
        self.git('-C', c, 'remote', 'add', 'origin', self.w.path('remote.git'))
        self.git('-C', c, 'push', '-q', 'origin', 'main')
        self.git('clone', '-q', self.w.path('remote.git'), self.w.path('other'))
        self.git('-C', self.w.path('other'), 'commit', '-q', '--allow-empty', '-m', 'two')
        self.git('-C', self.w.path('other'), 'push', '-q', 'origin', 'main')
        self.head = lambda: self.git('-C', c, 'rev-parse', 'HEAD')

    def git(self, *a):
        return subprocess.run(['git', *a], env=self.w.env, check=True, capture_output=True, text=True).stdout.strip()

    def test_fast_forward(self):
        old = self.head()
        self.ok('update', 'scripts', '--dry-run')
        self.assertEqual(self.head(), old)
        self.ok('update', 'scripts')
        self.assertEqual(self.head(), self.git('-C', self.w.path('other'), 'rev-parse', 'HEAD'))
        self.assertIn('already', self.ok('update', 'scripts').out)

    def test_not_over_local_work(self):
        old = self.head()
        self.w.write('checkout/f.txt', 'changed here')
        self.ok('update', 'scripts', code=REFUSED)
        self.git('-C', self.w.path('checkout'), 'commit', '-qam', 'mine')
        old = self.head()
        self.ok('update', 'scripts', code=REFUSED)
        self.assertEqual(self.head(), old)

    def test_not_while_a_step_runs(self):
        self.w.add('bf-a-s1', 201)
        self.w.flag('hold')
        self.ok('start', 'bf-a-s1')
        self.no(LOCKED, 'one-step', 'update', 'scripts')

    def test_engine_from_a_folder(self):
        self.ok('update', 'engine', code=USAGE)
        self.w.write('new/bluefire', '#!/bin/sh\n', 0o755)
        self.w.write('new/bluefire-engine', '#!/bin/sh\n', 0o755)
        self.ok('update', 'engine', '--platform', 'linux', '--from', self.w.path('new'), code=FAILED)       # not programs: the old one stays
        self.assertEqual(os.listdir(self.w.path('blind/dist')), ['linux'])
        for f in ('bluefire', 'bluefire-engine'):
            shutil.copy(shutil.which('true'), self.w.path('new', f))
        self.ok('update', 'engine', '--platform', 'linux', '--from', self.w.path('new'))
        self.assertEqual(len(os.listdir(self.w.path('blind/dist'))), 2)


# ---------------------------------------------------------------- against the real scripts
class RealScripts(unittest.TestCase):
    """The PowerShell bf sends, with the real pve.ps1 and pvel.ps1 and a made-up Proxmox behind Invoke-Pve."""
    @classmethod
    def setUpClass(cls):
        if not shutil.which('pwsh'):
            raise unittest.SkipTest('pwsh is not installed')
        cls.d = tempfile.mkdtemp(prefix='bf-real-')
        cls.addClassCleanup(shutil.rmtree, cls.d, True)
        p = cls.pve = os.path.join(cls.d, 'lab', 'proxmox')
        private = shutil.ignore_patterns('vms', 'vms.json', 'rounds', 'pve.json', 'results.ndjson', 'held-out.txt', 'audit-backfill*', '*.crt', '*.pem', '__pycache__')
        shutil.copytree(os.path.dirname(HERE), p, ignore=private)
        shutil.copytree(os.path.join(os.path.dirname(os.path.dirname(HERE)), 'local'), os.path.join(cls.d, 'lab', 'local'), ignore=private)
        os.makedirs(p + '/vms')
        with open(p + '/pve.json', 'w') as h:
            json.dump(dict(node='n1', pool='colby-pool', storage='s', templates={}), h)

    def cfg(self, side):
        return type('C', (), dict(side=side, blind=self.d, exe='x'))

    def ps(self, side, text, **env):
        r = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', text], cwd=self.d, env={**os.environ, 'PVE_HOST': 'https://127.0.0.1:1', 'PVE_TOKEN_ID': 'x', 'PVE_TOKEN_SECRET': 'y', 'BF_BLIND': self.d, 'BF_EXE': 'x', **env},
                           capture_output=True, text=True, timeout=120)
        return r.returncode, r.stdout + r.stderr

    BODIES = dict(build=dict(scenario='s-a', seed=1), resume={}, start={}, run={}, score={}, engine={}, delete=dict(gone=False), snapshot=dict(snapshot='x1'), rollback=dict(snapshot='practice'), power=dict(on=True), void={}, reaudit=dict(what='deep'),
                  buildlog={}, guest=dict(seconds=60), key={}, holdout=dict(scenario='s-a'), template=dict(os='win11'), finish=dict(os='win11'), overlay=dict(files=['a.ps1']))
    MORE = [('delete', dict(gone=True)), ('buildlog', dict(save=True)), ('power', dict(on=False, hard=True)), ('reaudit', dict(what='forensics'))]

    def test_every_step_parses_and_names_real_functions(self):
        for side in ('windows', 'linux'):
            texts = {f'{k}-{i}': actions.body(self.cfg(side), k, 'bf-a-s1', 201, **a) for i, (k, a) in enumerate([*self.BODIES.items(), *self.MORE]) if side == 'windows' or (k != 'overlay' and a != dict(what='forensics'))}
            f = os.path.join(self.d, f'{side}.json')
            with open(f, 'w') as h:
                json.dump(texts, h)
            rc, out = self.ps(side, f". ./lab/proxmox/{rules.SIDES[side].script}; $bad = 0; $j = Get-Content '{f}' -Raw | ConvertFrom-Json; foreach ($p in $j.PSObject.Properties) {{ $e = $null; "
                              "$a = [System.Management.Automation.Language.Parser]::ParseInput($p.Value, [ref]$null, [ref]$e); if ($e) { \"$($p.Name): $e\"; $bad++ }; "
                              "$a.FindAll({ $args[0] -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $n = $_.GetCommandName(); "
                              "if ($n -and $n -notlike './*' -and -not (Get-Command $n -ErrorAction Ignore)) { \"$($p.Name): no $n\"; $bad++ } } }; exit $bad")
            self.assertEqual((rc, out.strip()), (0, ''), side)

    FAKE = r'''; $calls = [System.Collections.ArrayList]@()
function Invoke-Pve([string]$Method, [string]$Path, $Body) { [void]$calls.Add("$Method $Path"); [Console]::WriteLine("CALL $Method $Path")
  if ($Path -match 'cluster/resources') { return [pscustomobject]@{ vmid = 201; name = $env:T_NAME; pool = $env:T_POOL; status = 'stopped'; type = 'qemu'; template = 0 } }
  if ($Path -match '/config') { return [pscustomobject]@{ name = $env:T_NAME; template = $env:T_TEMPLATE } }
  if ($Path -match 'status/current') { return [pscustomobject]@{ status = 'stopped' } } }
function Wait-PveTask { }; function Start-Sleep { }; '''

    def record(self, **k):
        with open(self.pve + '/vms/bf-a-s1.json', 'w') as h:
            json.dump(dict(name='bf-a-s1', vmid=201, os='win11', scenario='s-a', seed=1, status='playing', phase='waiting for the config', created='2026-01-01T09:00:00Z', round='') | k, h)

    def delete(self, name='bf-a-s1', pool='colby-pool', template=''):
        c = actions.ps(self.cfg('windows'), '')[-1]
        return self.ps('windows', c + self.FAKE + "$ErrorActionPreference = 'Stop'; " + actions.body(self.cfg('windows'), 'delete', 'bf-a-s1', 201, gone=False), T_NAME=name, T_POOL=pool, T_TEMPLATE=template)

    def test_delete_checks_again_with_the_real_functions(self):
        for how in (dict(name='other'), dict(pool='homelab'), dict(template='1'), dict(name='BF-A-S1')):
            with self.subTest(how):
                self.record()
                rc, out = self.delete(**how)
                self.assertNotEqual(rc, 0, out)
                self.assertNotIn('CALL DELETE', out)
        self.record(vmid=202)
        rc, out = self.delete()
        self.assertNotEqual(rc, 0, out)
        self.assertNotIn('CALL DELETE', out)
        self.record(status='played')
        rc, out = self.delete()
        self.assertIn('CALL DELETE', out)
        self.assertIn('/qemu/201?', out)
        self.assertEqual(rc, 0, out)

    def test_the_asked_toolkit_branch_is_played_on_freebsd(self):
        """pvel.ps1 prefers cpBranchBsd over BFL_CPBRANCH; bf's --toolkit must not be lost that way."""
        old = open(self.pve + '/pve.json').read()
        self.addCleanup(lambda: open(self.pve + '/pve.json', 'w').write(old))
        with open(self.pve + '/pve.json', 'w') as h:
            json.dump(dict(json.loads(old), pool='colby-linux', cpBranch='one', cpBranchBsd='two'), h)
        cfg = self.cfg('linux')
        text = actions.ps(cfg, "(Get-PveCpBranch) + ',' + (Get-PveCpBranch -Bsd)")[-1]
        for tk, want in ((None, 'one,two'), ('asked', 'asked,asked')):
            rc, out = self.ps('linux', text, **actions.ps_env(cfg, None, tk))
            self.assertEqual((rc, out.strip().splitlines()[-1]), (0, want), out)

    def test_void_row_is_the_pipelines(self):
        self.record()
        rc, out = self.ps('windows', actions.ps(self.cfg('windows'), actions.body(self.cfg('windows'), 'void', 'bf-a-s1', 201))[-1], BF_NOTE="it's \"broken\"", BF_DIR='/r/bf-a-s1-20260101-101010')
        self.assertEqual(rc, 0, out)
        with open(self.pve + '/results.ndjson', encoding='utf-8-sig') as h:
            row = json.loads(h.read())
        with open(self.pve + '/pve.ps1', encoding='utf-8-sig') as h:
            src = h.read()
        want = re.search(r'function Stop-PveVoidRound.*?\$row = \[ordered\]@\{(.*?)\n  \}', src, re.S) or re.search(r'function Stop-PveVoidRound.*?@\{(.*?)\}\s*\n.*?Add-Content', src, re.S)
        for k in ('ts', 'name', 'scenario', 'seed', 'void', 'voidReason', 'voidAt', 'score', 'max', 'misses', 'dir'):
            self.assertIn(k, row)
            self.assertRegex(want.group(0), rf'\b{k}\b')
        self.assertEqual((row['void'], row['voidReason'], row['max'], row['misses']), (True, 'it\'s "broken"', None, []))
        with open(self.pve + '/vms/bf-a-s1.json', encoding='utf-8-sig') as h:
            v = json.load(h)
        self.assertEqual(v['status'], 'played')
        self.assertRegex(v['phase'], r'\bVOID\b')
        rc, out = self.ps('windows', '. ./lab/proxmox/pve.ps1; @(Get-PveScoredRows).Count')
        self.assertEqual((rc, out.strip()), (0, '0'), out)


if __name__ == '__main__':
    unittest.main()
