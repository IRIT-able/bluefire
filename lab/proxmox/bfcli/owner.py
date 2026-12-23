"""Who drives a side. One operator at a time, so that two of them cannot work on the same slot by accident.

Three records are combined, none of them new to the pipeline except the first:
  state/owner.json        the operator who holds this side through bf
  the watchdog's PAUSE    written by stop-agent: the Claude agent is off on purpose
  the agent itself        a claude process in the tmux session `pipeline`
While the agent runs, or is gone without stop-agent (the watchdog brings it back within minutes), it holds the side. On the
grok-crew machine `crew owner` also has its say before a command is passed on.
It protects against accidents, not against a person who gives another person's name with --as. The agent's name cannot be given at all.
"""
import getpass
import json
import os
import re
import socket

from . import jobs
from .core import BfError, CANNOT_CHECK, LOCKED, ago, epoch, read_json, refused, run, utc, write_atomic

AGENT = 'claude'


def panes():
    """-> (processes of the panes of tmux session `pipeline`, '' or why nobody can tell)."""
    rc, out, err = run(['tmux', 'list-panes', '-s', '-t', '=pipeline', '-F', '#{pane_pid}'], timeout=10)
    if rc == 0:
        return {int(x) for x in out.split() if x.isdigit()}, ''
    if rc == 127 or re.search(r"no server running|can't find session|no such file|error connecting|session not found", err, re.I):
        return set(), ''
    return set(), f'tmux does not say whether the agent is running ({err.strip()[:80]})'


def is_claude(p):
    return p['comm'] == AGENT or bool(re.match(r'\S*/claude(\s|$)', p['cmd']))


def am_i_the_agent(procs):
    """Is this command run by the pipeline's own agent: a claude above it, in a pane of tmux session `pipeline` on this controller?"""
    line = jobs.above(procs, os.getpid())
    mine = [p for p in line if is_claude(procs[p])]
    return bool(mine) and bool(panes()[0] & set(jobs.above(procs, mine[0])))


def whoami(given=None, cfg=None):
    """--as, else BF_OPERATOR, else the AI agent this runs under, else the person and where they came from.
    'claude' alone is the pipeline's agent and nobody else: any other Claude is claude@<this machine>."""
    name, procs = given or os.environ.get('BF_OPERATOR'), jobs.processes()
    if not name:
        for p in jobs.above(procs, os.getpid()):
            if is_claude(procs[p]):
                name = AGENT
            elif re.match(r'(\S*/)?grok(\s|$)', procs[p]['cmd']) or procs[p]['comm'] == 'grok':
                name = 'grok'
            if name:
                break
        else:
            ip = (os.environ.get('SSH_CONNECTION') or '').split(' ')[0]
            name = f'{getpass.getuser()}@{ip}' if ip else getpass.getuser()
        given = None
    if name.lower() == AGENT:
        if cfg and cfg.side and am_i_the_agent(procs):
            return AGENT
        if cfg and cfg.side and (given or os.environ.get('BF_OPERATOR')):
            raise refused('owner', f"'{AGENT}' is the agent in tmux session pipeline of this controller, and this command does not come from it", 'leave --as out, or use a name of your own')
        name = f'{AGENT}@' + (re.sub(r'[^\w.-]', '-', socket.gethostname().split('.')[0])[:40] or 'elsewhere')
    if not re.fullmatch(r'[\w.@:%-]{1,60}', name):
        raise BfError(2, f'operator name {name!r}: letters, digits and . _ @ : - only')
    return name


class Ownership:
    def __init__(self, cfg, store):
        self.cfg, self.store, self.file = cfg, store, os.path.join(cfg.state, 'owner.json')

    def claim_record(self):
        try:
            c = read_json(self.file)
            if not isinstance(c, dict) or not isinstance(c.get('operator'), str) or not c['operator']:
                raise ValueError
            return c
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
        its, unclear = panes()
        if unclear:
            return 'unknown', unclear
        if its:
            procs = jobs.processes()
            if any(is_claude(p) and its & set(jobs.above(procs, p['pid'])) for p in procs.values()):
                return 'running', 'the Claude agent is running in tmux session pipeline'
            if not procs:
                return 'unknown', 'cannot read the processes of this machine'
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
