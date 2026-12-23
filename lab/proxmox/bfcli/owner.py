"""Who drives a side. One operator at a time, so that two of them cannot work on the same slot by accident.

Three records are combined, none of them new to the pipeline except the first:
  state/owner.json        the operator who holds this side through bf
  the watchdog's PAUSE    written by stop-agent: the Claude agent is off on purpose
  the agent itself        a claude process in the tmux session `pipeline`
While the agent runs, or is gone without stop-agent (the watchdog brings it back within minutes), it holds the side. On the
grok-crew machine `crew owner` also has its say before a command is passed on.
It protects against accidents, not against somebody who gives a false --as name.
"""
import getpass
import json
import os
import re

from . import jobs
from .core import BfError, CANNOT_CHECK, LOCKED, ago, epoch, read_json, run, utc, write_atomic

AGENT = 'claude'


def whoami(given=None):
    """--as, else BF_OPERATOR, else the AI agent this runs under, else the person and where they came from."""
    name = given or os.environ.get('BF_OPERATOR')
    if not name:
        procs = jobs.processes()
        for p in jobs.above(procs, os.getpid()):
            m = re.search(r'(?:^|/)(claude|grok)(?:\s|$)', procs[p]['cmd'].split(' ')[0]) or re.fullmatch(r'(claude|grok)', procs[p]['comm'])
            if m:
                return m.group(1)
        ip = (os.environ.get('SSH_CONNECTION') or '').split(' ')[0]
        name = f'{getpass.getuser()}@{ip}' if ip else getpass.getuser()
    if not re.fullmatch(r'[\w.@:%-]{1,60}', name):
        raise BfError(2, f'operator name {name!r}: letters, digits and . _ @ : - only')
    return name


class Ownership:
    def __init__(self, cfg, store):
        self.cfg, self.store, self.file = cfg, store, os.path.join(cfg.state, 'owner.json')

    def claim_record(self):
        try:
            return read_json(self.file)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            raise BfError(CANNOT_CHECK, f'cannot read {self.file}, so nobody can tell who holds this side') from None

    def agent(self):
        """-> (state, text). running; stopped (on purpose, or there is no agent setup here); away (gone, but the watchdog will bring it back); unknown."""
        pause = None
        try:
            pause = read_json(os.path.join(self.cfg.watchdog, 'PAUSE'))
            pause = pause if isinstance(pause, dict) and pause.get('agent') else None
        except (OSError, ValueError):                               # absent, or a plain `touch PAUSE`: that stops fixes, not the agent
            pass
        rc, out, err = run(['tmux', 'list-panes', '-s', '-t', '=pipeline', '-F', '#{pane_pid}'], timeout=10)
        if rc == 0:
            procs = jobs.processes()
            panes = {int(x) for x in out.split() if x.isdigit()}
            for p in procs.values():
                if (p['comm'] == 'claude' or re.match(r'\S*/claude(\s|$)', p['cmd'])) and panes & set(jobs.above(procs, p['pid'])):
                    return 'running', 'the Claude agent is running in tmux session pipeline'
            if not procs:
                return 'unknown', 'cannot read the processes of this machine'
        elif rc != 127 and not re.search(r"no server running|can't find session|no such file|error connecting|session not found", err, re.I):
            return 'unknown', f'tmux does not say whether the agent is running ({err.strip()[:80]})'
        if pause:
            return 'stopped', f"the Claude agent was stopped {pause.get('at') or ''} by {pause.get('by') or 'someone'}: {pause.get('why') or 'no reason given'}"
        if os.path.exists(os.path.join(self.cfg.watchdog, 'watchdog.py')):
            return 'away', 'the Claude agent is not running, but nobody stopped it on purpose: the watchdog will start it again'
        return 'stopped', 'no agent and no watchdog on this machine'

    def holder(self):
        """-> dict(operator, since, why, how). operator is None when the side is free."""
        state, text = self.agent()
        c = self.claim_record()
        d = dict(operator=None, since=None, why=text, how='free', agent=state, claim=c and c.get('operator'))
        if state in ('running', 'away'):
            d.update(operator=AGENT, how='agent')
        elif state == 'unknown':
            d.update(operator='unknown', how='unknown')
        elif c:
            d.update(operator=c.get('operator'), since=c.get('since'), why=c.get('why') or '', how='claim')
        return d

    def check(self, operator):
        """Raises unless this operator may change something here. True: the side is free and must be claimed first."""
        h = self.holder()
        if h['how'] == 'unknown':
            raise BfError(CANNOT_CHECK, h['why'], 'nothing was changed', 'owner')
        if h['claim'] and h['how'] == 'agent' and h['claim'] != AGENT:
            raise BfError(LOCKED, f"{h['claim']} holds this side, but {h['why']}: two operators at once",
                          'stop the agent (bf agent stop "why"), or let go of the side (bf release)', 'owner')
        if h['operator'] is None:
            return True
        if h['operator'] == operator:
            return False
        if h['how'] == 'agent':
            raise BfError(LOCKED, f"the {self.cfg.side} side belongs to the Claude agent: {h['why']}", 'to take over: bf agent stop "why", then run your command again', 'owner')
        raise BfError(LOCKED, f"the {self.cfg.side} side is held by {h['operator']} since {ago(epoch(h['since']))} ago ({h['why'] or 'no reason given'}); you are {operator}",
                      'ask them for `bf release`, or take it with bf claim --take "why"', 'owner')

    def claim(self, operator, why, auto=False):
        write_atomic(self.file, json.dumps(dict(operator=operator, since=utc(), why=why, auto=auto)) + '\n')

    def release(self):
        try:
            os.unlink(self.file)
        except FileNotFoundError:
            pass
