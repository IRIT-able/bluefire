"""What may be shown. The player of a blind round must not learn what was planted, so before the score only these get through:
the files a player works from, and build output that is known to be harmless. Everything else is withheld, not guessed about."""
import os
import re

from . import lab
from .core import BfError, NOT_FOUND, refused

# Files of a round folder. The first group is what the image and the toolkit show a player; the second names answers.
PLAYER_FILES = {
    'readme': ('readme.txt', 'readme.html'), 'questions': ('forensics-questions.txt',), 'forensics': ('report.txt', 'forensics.out'), 'audit': ('audit.txt', 'audit.out'),
    'deep': ('recon.txt', 'recon.out'), 'audit-check': ('audit-check.json',), 'config': ('cp-config.psd1', 'config.conf'), 'run': ('run.out',),
    'log': ('cp-log.txt',), 'errors': ('cp-errors.txt',), 'round': ('round.json',), 'toolkit': ('toolkit.txt', 'toolkit-played.txt', 'toolkit-delivered.txt'),
    'rerun': ('audit-rerun.txt', 'forensics-rerun.txt'),
}
ANSWER_FILES = {'debug': ('debug.html',), 'coverage': ('audit-coverage.json',), 'score': ('score.json',)}

# Build output: whole lines from pve.ps1 / pvel.ps1 that carry no scenario content.
SAFE_LINE = re.compile(r'''
    \S+\ \(VM\ \d+,\ seed\ \d+\)\ building\.\.\. |
    \S+\ built\ in\ \d+\ min\ \(\d+\ forensics\ questions(,\ engine\ \w+)?\);\ shutting\ down\.\.\. |
    DONE:\ \S+\ ready\ \(snapshot\ 'practice'\)\.\ Key:\ \S+ |
    pool\ \S+:\ \d+\ running,\ \d+\ starting,\ cap\ \d+\.\ \S+\ waits\ for\ room\. |
    \S+\ :\ no\ finished\ build\ after\ \d+\ min\ \(Watch-Pve\w+\ \S+\) |
    bf:\ .* | \s*''', re.X)
# Messages from the host side (Proxmox, the network, a missing file): only the matching part is shown, never what follows it.
HOST_ERROR = re.compile(r'''
    Proxmox\ task\ [\w:!@.-]+\ :\ [\w-]+(\ (hookscript\ error|got\ timeout|unable\ to\ [\w\ ]{1,60}|can't\ lock\ file|start\ failed))? |
    set\ PVE_HOST,\ PVE_TOKEN_ID | set\ PVE_HOST | create\ \S+pve\.json\ first | pve\.json\ pool\ is |
    public\ scenario,\ not\ built | no\ scenario\ [\w./\\-]+ | [\w-]+\ does\ not\ validate | [\w-]+\ needs\ an\ old\ installer |
    [\w-]+\ already\ exists | [\w-]+\ :\ VM\ \d+\ no\ longer\ exists | refusing\ to\ touch\ it | [\w-]+\ did\ not\ shut\ down | upload\ of\ \S+\ failed |
    no\ \w+\ template\ yet | \S+\ missing:\ make\ \w+ | hookscript\ error | Permission\ check\ failed | No\ space\ left\ on\ device |
    Connection\ refused | connection\ attempt\ failed | actively\ refused | No\ such\ host | HttpClient\.Timeout | guest\ agent\ is\ not\ running |
    guest\ command\ still\ running\ after\ \d+\ s''', re.X)
ANSI = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07')


def build_line(line):
    """One line of a build's output -> (what may be shown, was something withheld)."""
    s = ANSI.sub('', line).rstrip('\r\n')
    if SAFE_LINE.fullmatch(s):
        return s, False
    m = re.match(r"([A-Za-z0-9-]+) FAILED:", s)
    if m:
        return f'{m.group(1)} FAILED (the cause is withheld: it can name what was planted)', True
    m = HOST_ERROR.search(s)
    if m:
        return m.group(0), m.group(0) != s.strip()
    return None, True


def scored_round(rows, folder):
    """The results row that scored this round folder, or None."""
    n = lab.base(folder)
    return next((r for r in reversed(rows) if lab.is_scored(r) and lab.base(r.get('dir')) == n), None)


def is_held_out(cfg, row):
    return row_held_out(row) or row.get('scenario') in held_out_names(cfg)


def row_held_out(row):
    """Marked in the row, or only in its note, as before the field existed."""
    return bool(row.get('heldOut')) or row.get('roundKind') == 'held-out' or bool(re.search(r'\bheld[ -]?out\b', str(row.get('note')), re.I))


def held_out_names(cfg, rows=None):
    return lab.held_out(cfg) | {r.get('scenario') for r in (lab.results(cfg) if rows is None else rows) if row_held_out(r)}


def in_play(cfg, scenario, rows):
    """VMs of this scenario whose round (or replay) is open right now: whoever plays them must not see old answers meanwhile."""
    return [v['name'] for v in lab.records(cfg) if scenario and v.get('scenario') == scenario and lab.outcome(v, rows) in ('in a round', lab.NOT_STARTED)]


def need_not_in_play(cfg, scenario, rows, what):
    now = in_play(cfg, scenario, rows)
    if now:
        raise refused('blind', f'{what} is not shown while {scenario} is being played: {", ".join(now)}', 'wait for its score, or end that round (bf void)')


def need_answers_open(cfg, folder, rows, what):
    """Raises unless this round is scored, its scenario is not held-out, and no VM of the scenario is in a round."""
    row = scored_round(rows, folder)
    if not row:
        raise refused('blind', f'{what} is not shown before the round {lab.base(folder)} is scored', 'bf run or bf score records the score')
    if is_held_out(cfg, row):
        raise refused('blind', f"{row.get('scenario')} is held-out: only its totals are recorded and shown")
    need_not_in_play(cfg, row.get('scenario'), rows, what)
    return row


def vm_scored(cfg, rec, rows):
    """Has this VM a scored round, no held-out scenario, and is the scenario in no round? Then its build log holds no secret any more."""
    mine = [r for r in lab.rows_of(rows, rec) if lab.is_scored(r)]
    return bool(mine) and rec.get('scenario') not in held_out_names(cfg, rows) and not in_play(cfg, rec.get('scenario'), rows)


def need_scenario_open(cfg, scenario, rows):
    """A scenario's own file: only when it was scored on this side, is not held-out, and no VM of it is still waiting for its score."""
    if scenario in held_out_names(cfg, rows):
        raise refused('blind', f'{scenario} is held-out')
    if not any(r.get('scenario') == scenario and lab.is_scored(r) for r in rows):
        raise refused('blind', f'{scenario} has no scored round yet')
    waiting = [v['name'] for v in lab.records(cfg) if v.get('scenario') == scenario and not any(lab.is_scored(r) for r in lab.rows_of(rows, v))]
    if waiting:
        raise refused('blind', f'{scenario} is still being played blind: {", ".join(waiting)}')
    need_not_in_play(cfg, scenario, rows, 'a scenario')


def round_file(cfg, folder, what, rows):
    """'audit', 'readme', ... or a file name -> its path, when it may be shown."""
    if what == 'deep' and cfg.side == 'windows':                    # one report there: Full-Audit.ps1 is the deep audit
        what = 'audit'
    names = PLAYER_FILES.get(what) or ANSWER_FILES.get(what) or (what,)
    if any('/' in n or '\\' in n or n.startswith('.') for n in names):
        raise BfError(NOT_FOUND, f'no file {what} in a round folder')
    allowed = {n for group in PLAYER_FILES.values() for n in group}
    if not set(names) <= allowed:                                   # an answer file, or one nobody has judged yet
        need_answers_open(cfg, folder, rows, what)
    there = [f for f in (os.path.join(folder, n) for n in names) if os.path.isfile(f)]
    if what == 'rerun':                                             # the deep audit or the forensics report: the one that ran last
        there.sort(key=os.path.getmtime, reverse=True)
    if there:
        return there[0]
    raise BfError(NOT_FOUND, f'{lab.base(folder)} has no {what}', 'bf report <vm> lists the files')
