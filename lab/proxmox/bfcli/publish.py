"""Publishing to a public repository: save the old main as a tag, check every commit that would become public, push without force.

Every commit between the old main and the new one is checked, not just the final tree: a file that was added and removed again is
public for good once its commit is pushed. When something cannot be checked (no blind names of one side, a binary, no answer from the
remote), nothing is pushed. What is private, binary or credit for an AI tool is defined in rules.py.
"""
import difflib
import glob
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import time

from . import lab
from .core import BfError, CANNOT_CHECK, CREDENTIALS, FAILED, USAGE, credentials, halfway, refused, run
from .rules import AI_AUTHOR, LOOK_ALIKE, SAME_SCENARIO, credits_ai, not_text, private_name

SECRETS = [(re.compile(rx), what) for rx, what in (
    (r'-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----', 'private key'), (r'\b[\w.-]+@[\w-]+![\w.-]+=[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\b', 'Proxmox token'),
    (r'(?i)(?:TOKEN_SECRET|ACCESS_SECRET|coachDebugPassphrase|studentPassword)["\']?\s*[=:]\s*["\']?(?!(?-i:[A-Z]+(?:_[A-Z]+)+)\b)(?![<$%{(\[.]|not-a-|example|changeme|your)[^\s"\',;)]{8,}', 'a secret written out'),
    (r'(?i)(?:ACCESS_SECRET|coachDebugPassphrase|studentPassword)["\']?\s*[=:]\s*(?:"(?![<$%{(\[.]|not-a-|example|changeme|your)[^"\n]{8,}"|\'(?![<$%{(\[.]|not-a-|example|changeme|your)[^\'\n]{8,}\')', 'a secret written out'),
    (r'\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_\w{40,}', 'GitHub token'), (r'\bsk-ant-[\w-]{20,}|\bxai-[A-Za-z0-9]{20,}|\bsk-[A-Za-z0-9]{32,}\b', 'AI service key'),
    (r'\bAKIA[0-9A-Z]{16}\b', 'AWS key'), (r'\b[0-9a-f]{32}\.access\b', 'Cloudflare access id'), (r'\bxox[abprs]-[\w-]{20,}', 'Slack token'))]
LINE = re.compile('\r\n|\r|\n')
TOOLKIT = {b'run-all.sh', b'windows/CP-Run.ps1'}
PRIVATE_IP = re.compile(r'\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b')


class Repo:
    def __init__(self, path):
        self.path = path
        rc, out, _ = self.git('rev-parse', '--show-toplevel')
        if rc:
            raise BfError(USAGE, f'{path} is not a git repository')
        self.path = out.strip()

    def git(self, *a, timeout=300, cwd=None):
        return run(['git', '-C', cwd or self.path, '-c', 'core.quotePath=false', '-c', 'push.followTags=false', '-c', 'push.recurseSubmodules=no', *a], timeout=timeout, env=self.env())

    @staticmethod
    def env():
        """No questions, and the history as it is: replace refs and grafts are local, a push sends the real objects."""
        return dict(os.environ, GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='never', GIT_NO_REPLACE_OBJECTS='1', GIT_GRAFT_FILE=os.devnull)

    def raw(self, *a, data=None):
        """git's output as bytes: a carriage return or a UTF-16 text must not change on the way."""
        r = subprocess.run(['git', '-C', self.path, *a], input=data, stdin=None if data is not None else subprocess.DEVNULL, capture_output=True, env=self.env(), timeout=300)
        if r.returncode:
            raise BfError(CANNOT_CHECK, f"git {a[0]} failed: {scrub(r.stderr.decode('utf-8', 'replace').strip())[:300]}", 'nothing was pushed')
        return r.stdout

    def tree(self, commit):
        """path (bytes) -> (mode, object) of every file of a commit."""
        out = {}
        for x in self.raw('ls-tree', '-r', '-z', '--full-tree', commit).split(b'\0'):
            if x:
                about, path = x.split(b'\t', 1)
                mode, _, i = about.decode().split()
                out[path] = (mode, i)
        return out

    def objects(self, ids):
        """object -> its content, as bytes."""
        ids = list(ids)
        raw, at, out = self.raw('cat-file', '--batch', data=''.join(i + '\n' for i in ids).encode()) if ids else b'', 0, {}
        for i in ids:
            end = raw.index(b'\n', at)
            about = raw[at:end].split()
            if len(about) != 3 or about[0].decode() != i:
                raise BfError(CANNOT_CHECK, f'git does not have the object {i[:12]}', 'nothing was pushed')
            size = int(about[2])
            out[i], at = raw[end + 1:end + 1 + size], end + size + 2
        return out

    def need(self, *a, code=CANNOT_CHECK, say=None):
        rc, out, err = self.git(*a)
        if rc:
            raise BfError(code, say or f"git {a[0]} failed: {scrub(err.strip() or out.strip())[:300]}", 'nothing was pushed' if code == CANNOT_CHECK else '')
        return out

    def commit(self, ref):
        if not ref or ref.startswith(('-', '+')) or ':' in ref:
            raise BfError(USAGE, f'{ref!r} is not a branch or commit')
        rc, out, _ = self.git('rev-parse', '--verify', '--quiet', ref + '^{commit}')
        if rc:
            raise BfError(USAGE, f'no branch or commit {ref} in {self.path}')
        return out.strip()

    def remote(self, given=None):
        names = self.need('remote').split()
        if given:
            if given not in names:
                raise BfError(USAGE, f'no remote {given} in {self.path}')
            return given
        mine = [n for n in names if re.search(r'[:/]IRIT-able/', self.need('remote', 'get-url', n), re.I)]
        if mine:
            return mine[0]
        if names == ['origin']:
            return 'origin'
        raise BfError(USAGE, 'cannot tell which remote is the public repository', 'name it with --remote')

    def remote_refs(self, remote):
        out = self.need('ls-remote', remote)
        return dict(reversed(x.split('\t', 1)) for x in out.splitlines() if '\t' in x)


def scrub(text):
    return re.sub(r'(https?://)[^/@\s]+@', r'\1', text)


# ---------------------------------------------------------------- the checks
def blind_sources(cfg):
    dirs = [os.path.join(cfg.blind, 'scenarios')] + glob.glob(os.path.expanduser('~/bf-blind*/scenarios')) + list(cfg.blind_names)
    if cfg.backup:
        dirs += glob.glob(os.path.join(cfg.backup, 'latest', '*', 'scenarios'))
    return [d for d in dirs if os.path.isdir(d)]


class BlindSet:
    """What must not become public of the blind scenarios. Their text stays in here: only names, and only in a look-alike, are ever shown."""
    def __init__(self, dirs, public, public_lines=()):
        self.names, self.hashes, self.own, self.questions = set(), {}, {}, {}
        for d in dirs:
            for f in os.listdir(d):
                if f.endswith('.yaml') and f[:-5] not in public:
                    with open(os.path.join(d, f), 'rb') as h:
                        data = h.read()
                    n, text = f[:-5], data.decode('utf-8', 'replace')
                    self.names.add(n)
                    self.hashes[digest(data)] = n
                    lines = {x.strip() for x in text.splitlines() if x.strip()}
                    self.own[n] = lines - public_lines if len(lines - set(public_lines)) >= 3 else lines
                    self.questions[n] = [words(q) for q in questions(text)]
        self.patterns, self.themes = name_patterns(self.names, public)
        self.compared = {}

    def sides(self):
        return {s: sum(lab.side_of(n) == s for n in self.names) for s in ('windows', 'linux')}

    def copied(self, lines):
        """Do these lines hold a good part of one blind scenario? Another name, one line more or another order does not matter."""
        lines = {x.strip() for x in lines}
        return any(own and len(own & lines) / len(own) >= SAME_SCENARIO for own in self.own.values())

    def alike(self, text):
        """-> (ratio, scenario) of the blind question that is closest to this text."""
        w = words(text)
        key = ' '.join(w)
        if key not in self.compared:
            best, sw = (0, ''), set(w)
            for n, qs in self.questions.items() if len(w) >= 8 else ():
                for q in qs:
                    if len(sw & set(q)) / max(1, min(len(sw), len(set(q)))) >= .55:
                        best = max(best, (difflib.SequenceMatcher(None, w, q, autojunk=False).ratio(), n))
            self.compared[key] = best
        return self.compared[key]


def questions(yaml):
    """The question texts of a scenario, as plain text."""
    out = []
    for m in re.finditer(r'^\s*(?:-\s*)?(?:question|text|prompt|q)\s*:\s*(.+(?:\n\s{6,}\S.*)*)', yaml, re.M):
        s = re.sub(r'\s+', ' ', m.group(1)).strip(' \'">|-')
        if len(s) > 40:
            out.append(s)
    return out


def words(s):
    return re.findall('[a-z0-9]+', s.lower())


STRINGS = re.compile(r'"([^"\n]{40,600})"|\'([^\'\n]{40,600})\'|^(.{40,600}\?)[^\S\n]*$', re.M)
PROSE = ('.py', '.sh', '.ps1', '.psm1', '.psd1', '.md', '.bats', '.conf', '.example', '.txt', '.bash')


def digest(data):
    return hashlib.sha256(b'\n'.join(x.strip() for x in data.splitlines() if x.strip())).hexdigest()


def stem(n):
    return re.sub(r'-(hard|medium|easy)$', '', n)


def name_patterns(names, public=()):
    """A scenario's id with any of - _ . between its words, and the names of its VMs. The theme word alone is only a warning: many are ordinary words."""
    out, themes, taken = [], set(), {stem(n) for n in public}
    for n in sorted(names):
        s = stem(n)
        theme = re.sub(r'^(windows|winserver|ubuntu|debian|mint|freebsd)[0-9]*(-|$)', '', s)
        s = n if not theme or s in taken else s                     # debian12-easy: only the whole name says anything
        out.append(re.compile(r'(?<![A-Za-z0-9])' + '[-_.]+'.join(map(re.escape, s.split('-'))) + r'(?![A-Za-z0-9])'
                              + (r'|(?<![A-Za-z0-9])bfl?[-_]+' + '[-_.]+'.join(map(re.escape, theme.split('-'))) + r'[-_]+s\d+' if theme else ''), re.I))
        if theme:
            themes.add(theme.lower())
    return out, themes


def check_text(where, text, blind, own):
    """-> (what forbids publishing, what is only worth a look). Neither quotes the text."""
    bad, warn = [], []
    bad += [f'{where}: {what}' for rx, what in SECRETS if rx.search(text)]
    bad += [f'{where}: the value of {k}' for k, v in own.items() if v and len(v) > 5 and v in text]
    if any(rx.search(text) for rx in blind.patterns):
        bad.append(f'{where}: the name of a blind scenario')
    elif blind.themes & {w.lower() for w in re.findall(r'[A-Za-z]{4,}', text)}:
        warn.append(f'{where}: a word that is also the theme of a blind scenario')
    if PRIVATE_IP.search(text):
        warn.append(f'{where}: a private IP address')
    return bad, warn


def look_alikes(blind, path, text, lines=None):
    """Compares the longer texts of a toolkit file (only those on `lines`, when given) with the questions of the blind scenarios.
    -> (number compared, what was found: file, line, ratio and scenario, never the question)"""
    n, found = 0, []
    if path.lower().endswith(PROSE):
        for m in STRINGS.finditer(text):
            at = text.count('\n', 0, m.start()) + 1
            if lines is None or at in lines:
                n += 1
                ratio, name = blind.alike(next(g for g in m.groups() if g))
                if ratio >= LOOK_ALIKE:
                    found.append(f'{path}:{at}: {ratio:.2f} like a question of {name}')
    return n, found


def check_commits(repo, old, new, blind, own, toolkit=False):
    """Looks at every commit old..new, in git's own objects: no diff, attribute, setting or replace ref can hide a line.
    -> (problems, warnings, number of commits, number of texts compared with blind questions)"""
    commits = repo.need('rev-list', '--reverse', f'{old}..{new}').split()
    bad, warn, compared, trees = [], [], 0, {}

    def tree(c):
        if c not in trees:
            trees[c] = repo.tree(c)
        return trees[c]
    for c in commits:
        s, raw = c[:8], repo.objects([c])[c]
        head, _, msg = raw.partition(b'\n\n')
        parents = [x[7:].decode() for x in head.split(b'\n') if x.startswith(b'parent ')]
        if b'\0' in raw:
            bad.append(f'{s} message: not plain text, so it cannot be checked')
        msg = msg.decode('utf-8', 'replace')
        if credits_ai('\n'.join(LINE.split(msg)), message=True):
            bad.append(f'{s} message: credits an AI tool')
        for x in head.decode('utf-8', 'replace').split('\n'):
            m = re.match(r'\s*(author|committer|tagger) (.*?)(?: \d+ [-+]\d+)?$', x)
            if m and AI_AUTHOR.search(m.group(2)):
                bad.append(f'{s} {m.group(1)}: an AI tool')
        b, w = check_text(f'{s} message', raw.decode('utf-8', 'replace'), blind, own)
        bad += b
        warn += w
        # In a merge, only what is in none of its parents: the rest is in a commit of its own here, or public already.
        files = {p: e for p, e in tree(c).items() if all(tree(q).get(p) != e for q in parents)}
        before = {p: [tree(q)[p][1] for q in parents if p in tree(q) and tree(q)[p][0] != '160000'] for p in files}
        blobs = repo.objects({e[1] for e in files.values() if e[0] != '160000'} | {i for v in before.values() for i in v})
        for p, (mode, i) in files.items():
            try:
                path = p.decode('utf-8')
                odd = any(ord(x) < 32 or ord(x) == 127 for x in path)
            except UnicodeDecodeError:
                path, odd = p.decode('utf-8', 'backslashreplace'), True
            at = f'{s} {path}'
            if odd:
                bad.append(f'{s} {path!r}: a file name with control characters or in another encoding')
                continue
            why = 'a submodule: its content cannot be checked' if mode == '160000' else private_name(path)
            if why:
                bad.append(f'{at}: {why}')
            if any(rx.search(path) for rx in blind.patterns):
                bad.append(f'{at}: the name of a blind scenario')
            if mode == '160000':
                continue
            data = blobs[i]
            why = not_text(path, data)
            if why:
                bad.append(f'{at}: {why}')
                continue
            if digest(data) in blind.hashes:
                bad.append(f'{at}: the text of a blind scenario')
            known = {x for j in before[p] for x in LINE.split(blobs[j].decode('utf-8', 'replace'))}
            lines = LINE.split(data.decode('utf-8', 'replace'))
            new_lines = {n: x for n, x in enumerate(lines, 1) if x not in known}
            text = '\n'.join(new_lines.values())
            b, w = check_text(at, text, blind, own)
            bad += b
            warn += w
            if credits_ai(text):
                bad.append(f'{at}: credits an AI tool')
            if blind.copied(new_lines.values()):
                bad.append(f'{at}: the text of a blind scenario')
            if toolkit:
                n, found = look_alikes(blind, path, '\n'.join(lines), new_lines)
                compared += n
                bad += [f'{s} {x}' for x in found]
    if toolkit:                                                     # and all of it as it will be, also what is public already: the blind scenario may be newer
        files = repo.tree(new)
        blobs = repo.objects({i for mode, i in files.values() if mode != '160000'})
        for p, (mode, i) in files.items():
            if mode != '160000':
                n, found = look_alikes(blind, p.decode('utf-8', 'replace'), '\n'.join(LINE.split(blobs[i].decode('utf-8', 'replace'))))
                compared += n
                bad += found
    return list(dict.fromkeys(bad)), list(dict.fromkeys(warn)), len(commits), compared


# ---------------------------------------------------------------- the push
def prepare(cfg, path, ref='HEAD', remote=None, onto='main', merge=False):
    """Everything that can be checked without changing the remote. -> a plan for execute()."""
    repo = Repo(path)
    if not re.fullmatch(r'[A-Za-z0-9][\w./-]*', onto) or '..' in onto:
        raise BfError(USAGE, f'{onto!r} is not a branch name')
    remote = repo.remote(remote)
    if repo.need('remote', 'get-url', '--push', '--all', remote).split() != repo.need('remote', 'get-url', remote).split():
        raise BfError(USAGE, f'{remote} pushes to another address than it reads from, so what is there cannot be checked', 'use a remote with one address')
    if repo.need('rev-parse', '--is-shallow-repository').strip() != 'false':
        raise BfError(CANNOT_CHECK, 'this is a shallow clone: a commit could be missing from the check', 'git fetch --unshallow', 'publish')
    new = repo.commit(ref)
    if ref == 'HEAD':
        here = repo.git('rev-parse', '--abbrev-ref', 'HEAD')[1].strip()
        ref = here if here != 'HEAD' else new[:7]
    refs = repo.remote_refs(remote)
    old = refs.get(f'refs/heads/{onto}')
    if not old:
        raise BfError(CANNOT_CHECK, f'{remote} has no branch {onto}')
    repo.need('fetch', '--no-tags', remote, f'refs/heads/{onto}')
    plan = dict(repo=repo.path, remote=remote, url=scrub(repo.need('remote', 'get-url', remote).strip()), branch=onto, old=old, new=new, merged=False)
    if old == new or repo.git('merge-base', '--is-ancestor', new, old)[0] == 0:
        raise BfError(USAGE, f'{ref} is already in {onto}: nothing to publish')
    if repo.git('merge-base', '--is-ancestor', old, new)[0]:
        if not merge:
            raise refused('publish', f'{onto} on {remote} has commits that {ref} lacks: pushing would need force, which bf never does', f'merge {onto} into your branch first, or add --merge')
        plan.update(new=merge_commit(repo, old, new, ref, onto), merged=True)
    there = {p: i for p, (mode, i) in repo.tree(old).items() if re.search(rb'(^|/)scenarios/[^/]+\.yaml$', p)}
    public = {os.path.basename(p.decode('utf-8', 'replace'))[:-5] for p in there}
    lines = {x.strip() for t in repo.objects(set(there.values())).values() for x in t.decode('utf-8', 'replace').splitlines()}
    blind = BlindSet(blind_sources(cfg), public, lines)
    sides, toolkit = blind.sides(), bool(TOOLKIT & set(repo.tree(plan['new'])))
    lacking = [s for s, n in sides.items() if not n]
    if lacking:
        raise BfError(CANNOT_CHECK, f"found no blind scenarios of the {' and the '.join(lacking)} side on this machine, so their names cannot be looked for", 'give a folder that has them: --blind-names DIR', 'publish')
    asked = sum(map(len, blind.questions.values()))
    if toolkit and not asked:
        raise BfError(CANNOT_CHECK, 'the blind scenarios here have no question to compare the toolkit with', 'give a folder with the whole files: --blind-names DIR', 'publish')
    c = credentials()
    bad, warn, n, compared = check_commits(repo, old, plan['new'], blind, {k: c.get(k) for k in CREDENTIALS}, toolkit)
    if toolkit:
        plan['lookAlikes'] = f"look-alikes: {asked} questions against {compared} texts, {'see the problems' if any(' like a question of ' in b for b in bad) else f'none at {LOOK_ALIKE} or above'}"
    plan.update(commits=n, problems=bad, warnings=warn, blindNamesChecked=sides, tag=f"archive/{time.strftime('%Y-%m-%d', time.gmtime())}-{old[:7]}")
    have = refs.get('refs/tags/' + plan['tag'])
    if have and have != old:
        raise refused('publish', f"the tag {plan['tag']} exists and points somewhere else", 'look at it by hand: a saved old version is never overwritten')
    plan['tagExists'] = bool(have)
    if bad:
        e = refused('publish', f'{len(bad)} problem(s) in what would become public:\n  ' + '\n  '.join(bad[:40]), 'fix the commits themselves: a later commit that removes a file does not unpublish it')
        e.plan = plan
        raise e
    return plan


def merge_commit(repo, old, new, ref, onto):
    """Merges in a throwaway worktree: the checkout itself is not touched."""
    d = tempfile.mkdtemp(prefix='bf-merge-')
    t = os.path.join(d, 'tree')
    try:
        repo.need('worktree', 'add', '--detach', t, old)
        rc, out, err = repo.git('merge', '--no-ff', '-m', f'Merge {ref} into {onto}', new, cwd=t)
        if rc and not repo.git('ls-files', '-u', cwd=t)[1].strip():
            raise BfError(FAILED, 'git could not make the merge commit: ' + scrub(err.strip() or out.strip())[-300:])
        if rc:
            raise refused('publish', f'{ref} does not merge into {onto} cleanly', 'merge it by hand on your branch, test it, then publish')
        return repo.git('rev-parse', 'HEAD', cwd=t)[1].strip()
    finally:
        repo.git('worktree', 'remove', '--force', t)
        shutil.rmtree(d, ignore_errors=True)


def execute(plan):
    """Tag first, then main. Each push names both ends and has no force; the remote is asked again before and after."""
    repo, r = Repo(plan['repo']), plan['remote']
    if not plan['tagExists']:
        repo.need('push', r, f"{plan['old']}:refs/tags/{plan['tag']}", code=FAILED, say=None)
    done = f"the tag {plan['tag']} is on {r}"                          # from here on something was changed: no error may say otherwise
    try:
        refs = repo.remote_refs(r)
        if refs.get('refs/tags/' + plan['tag']) != plan['old']:
            raise BfError(FAILED, f"the tag {plan['tag']} did not arrive on {r}: {plan['branch']} was not touched")
        if refs.get('refs/heads/' + plan['branch']) != plan['old']:
            raise refused('publish', f"{plan['branch']} changed on {r} in the meantime: nothing was pushed to it", 'run the command again')
        repo.need('push', r, f"{plan['new']}:refs/heads/{plan['branch']}", code=FAILED)
        done += f" and {plan['branch']} was pushed"
        if repo.remote_refs(r).get('refs/heads/' + plan['branch']) != plan['new']:
            raise BfError(FAILED, f"{r} does not show the new {plan['branch']}: look at it by hand (the old one is tag {plan['tag']})")
    except BfError as e:
        raise (e if e.code == FAILED else halfway(e, done)) from None
    return plan
