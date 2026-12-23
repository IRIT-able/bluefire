"""Publishing to a public repository: save the old main as a tag, check every commit that would become public, push without force.

Every commit between the old main and the new one is checked, not just the final tree: a file that was added and removed again is
public for good once its commit is pushed. When something cannot be checked (no list of blind names, no answer from the remote),
nothing is pushed.
"""
import glob
import hashlib
import os
import re
import shutil
import tempfile
import time

from .core import BfError, CANNOT_CHECK, CREDENTIALS, FAILED, USAGE, credentials, refused, run

FORBIDDEN = [(re.compile(rx, re.I), what) for rx, what in (
    (r'(^|/)practice-vms[^/]*\.json$', 'student password'), (r'(^|/)results[^/]*\.ndjson$', 'results'), (r'(^|/)audit-backfill', 'audit results'),
    (r'(^|/)installers/', 'installers'), (r'(^|/)debs/', 'packages'), (r'(^|/)dist/', 'built binaries'),
    (r'(^|/)coach-keys/', 'answer keys'), (r'\.key\.html$', 'answer key'), (r'(^|/)rounds/', 'round folders'), (r'(^|/)vms/', 'VM records'), (r'(^|/)vms\.json$', 'VM records'),
    (r'(^|/)pve[^/]*(?<!\.example)\.json$', 'pipeline settings of one host'), (r'(^|/)pve\.env$', 'credentials'), (r'(^|/)bf\.json$', 'bf settings of one host'),
    (r'(^|/)backup\.json$', 'backup settings'), (r'(^|/)configs/bf-', 'config of a real round'), (r'(^|/)held-out\.txt$', 'held-out scenarios'),
    (r'(^|/)scenarios-hand/', 'hand-made scenarios with answers'), (r'(^|/)(credentials\.json|id_(rsa|ed25519|bluefire)[^/]*|\.env|\.git-credentials|auth\.json)$', 'credentials'),
    (r'\.(iso|qcow2|vmdk|msi|pem|pfx|p12)$', 'a binary, image or key file'), (r'(^|/)(bluefire-round-log|TASK-[0-9-]+)[^/]*\.md$', 'operator notes'),
)]
SECRETS = [(re.compile(rx), what) for rx, what in (
    (r'-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----', 'private key'), (r'\b[\w.-]+@[\w-]+![\w.-]+=[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\b', 'Proxmox token'),
    (r'(?i)(?:TOKEN_SECRET|ACCESS_SECRET|coachDebugPassphrase|studentPassword)["\']?\s*[=:]\s*["\']?(?!(?-i:[A-Z_]+)\b)(?![<$%{(\[]|not-a-|example|changeme|your)[^\s"\',;)]{8,}', 'a secret written out'),
    (r'\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_\w{40,}', 'GitHub token'), (r'\bsk-ant-[\w-]{20,}|\bxai-[A-Za-z0-9]{20,}|\bsk-[A-Za-z0-9]{32,}\b', 'AI service key'),
    (r'\bAKIA[0-9A-Z]{16}\b', 'AWS key'), (r'\b[0-9a-f]{32}\.access\b', 'Cloudflare access id'), (r'\bxox[abprs]-[\w-]{20,}', 'Slack token'))]
ATTRIBUTION = re.compile(r'(?im)^\s*co-authored-by:.*\b(claude|anthropic|grok|xai|gpt|openai|codex|copilot|cursor|gemini)\b|generated (with|by) .{0,20}\b(claude|grok|codex|copilot|cursor|gemini|chatgpt)\b|noreply@anthropic\.com')
PRIVATE_IP = re.compile(r'\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b')


class Repo:
    def __init__(self, path):
        self.path = path
        rc, out, _ = self.git('rev-parse', '--show-toplevel')
        if rc:
            raise BfError(USAGE, f'{path} is not a git repository')
        self.path = out.strip()

    def git(self, *a, timeout=300, cwd=None):
        env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='never')
        return run(['git', '-C', cwd or self.path, '-c', 'core.quotePath=false', *a], timeout=timeout, env=env)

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


def blind_list(dirs, public):
    """-> (names of blind scenarios, hashes of their files)."""
    names, hashes = set(), {}
    for d in dirs:
        for f in os.listdir(d):
            if f.endswith('.yaml') and f[:-5] not in public:
                names.add(f[:-5])
                with open(os.path.join(d, f), 'rb') as h:
                    hashes[digest(h.read())] = f[:-5]
    return names, hashes


def digest(data):
    return hashlib.sha256(b'\n'.join(x.strip() for x in data.splitlines() if x.strip())).hexdigest()


def name_patterns(names):
    """A scenario's id, and the names of its VMs. The theme word alone is only a warning: many are ordinary words."""
    out, themes = [], set()
    for n in sorted(names):
        s = re.sub(r'-(hard|medium|easy)$', '', n)
        theme = re.sub(r'^(windows|winserver|ubuntu|debian|mint|freebsd)[0-9]*-', '', s)
        out.append(re.compile(r'(?<![\w-])(?:bfl?-)?' + re.escape(s) + r'(?!\w)|(?<![\w-])bf-' + re.escape(theme) + r'-s\d+', re.I))
        themes.add(theme.lower())
    return out, themes


def check_text(where, text, names, themes, own):
    """-> (what forbids publishing, what is only worth a look). Neither quotes the text."""
    bad, warn = [], []
    bad += [f'{where}: {what}' for rx, what in SECRETS if rx.search(text)]
    bad += [f'{where}: the value of {k}' for k, v in own.items() if v and len(v) > 5 and v in text]
    if any(rx.search(text) for rx in names):
        bad.append(f'{where}: the name of a blind scenario')
    elif themes & {w.lower() for w in re.findall(r'[A-Za-z]{4,}', text)}:
        warn.append(f'{where}: a word that is also the theme of a blind scenario')
    if PRIVATE_IP.search(text):
        warn.append(f'{where}: a private IP address')
    return bad, warn


def check_commits(repo, old, new, names, hashes, own):
    """Looks at every commit old..new. -> (problems, warnings, number of commits)"""
    pats, themes = name_patterns(names)
    commits = repo.need('rev-list', '--reverse', f'{old}..{new}').split()
    bad, warn = [], []
    for c in commits:
        s = c[:8]
        msg = repo.need('show', '-s', '--format=%an <%ae>%n%cn <%ce>%n%B', c)
        if ATTRIBUTION.search(msg):
            bad.append(f'{s} message: credits an AI tool')
        b, w = check_text(f'{s} message', msg, pats, themes, own)
        bad += b
        warn += w
        parents = repo.need('rev-list', '--parents', '-n1', c).split()[1:]
        how = ['-c'] if len(parents) > 1 else ['--root']
        files = [f for f in repo.need('diff-tree', '-r', '-z', '--no-commit-id', '--no-renames', '--name-only', '--diff-filter=d', *how, c).split('\0') if f]
        for f in files:
            bad += [f'{s} {f}: {what}' for rx, what in FORBIDDEN if rx.search(f)]
            if any(rx.search(f.replace('/', ' ').replace('.', ' ')) for rx in pats):
                bad.append(f'{s} {f}: the name of a blind scenario')
            if f.endswith(('.yaml', '.yml', '.txt', '.md', '.json')) and digest(repo.need('show', f'{c}:{f}').encode('utf-8', 'replace')) in hashes:
                bad.append(f'{s} {f}: the text of a blind scenario')
        diff = repo.need('show', '--format=', '--unified=0', '--no-color', '--no-ext-diff', '--no-textconv', '--text', '--no-renames', '--cc' if len(parents) > 1 else '--root', c)
        for f, text in added(diff):
            b, w = check_text(f'{s} {f}', text, pats, themes, own)
            bad += b
            warn += w
    return list(dict.fromkeys(bad)), list(dict.fromkeys(warn)), len(commits)


def added(diff):
    """The added lines of a diff, per file."""
    out, f, plus, body = {}, '?', 1, False
    for x in diff.split('\n'):
        if x.startswith('diff --'):
            body, plus = False, 1
        elif not body and x.startswith('+++ '):
            f = re.sub(r'^b/', '', x[4:].strip().strip('"'))
        elif x.startswith('@@'):
            body, plus = True, max(1, len(x) - len(x.lstrip('@')) - 1)         # a merge has one column per parent
        elif body and '+' in x[:plus]:
            out.setdefault(f, []).append(x[plus:])
    return [(k, '\n'.join(v)) for k, v in out.items()]


# ---------------------------------------------------------------- the push
def prepare(cfg, path, ref='HEAD', remote=None, onto='main', merge=False):
    """Everything that can be checked without changing the remote. -> a plan for execute()."""
    repo = Repo(path)
    if not re.fullmatch(r'[A-Za-z0-9][\w./-]*', onto) or '..' in onto:
        raise BfError(USAGE, f'{onto!r} is not a branch name')
    remote = repo.remote(remote)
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
    dirs = blind_sources(cfg)
    public = {os.path.basename(f)[:-5] for f in repo.need('ls-tree', '-r', '--name-only', old).splitlines() if re.search(r'(^|/)scenarios/[^/]+\.yaml$', f)}
    names, hashes = blind_list(dirs, public)
    if not names:
        raise BfError(CANNOT_CHECK, 'found no blind scenarios on this machine, so their names cannot be looked for', 'give a folder that has them: --blind-names DIR', 'publish')
    c = credentials()
    bad, warn, n = check_commits(repo, old, plan['new'], names, hashes, {k: c.get(k) for k in CREDENTIALS})
    plan.update(commits=n, problems=bad, warnings=warn, blindNamesChecked=len(names), tag=f"archive/{time.strftime('%Y-%m-%d', time.gmtime())}-{old[:7]}")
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
    refs = repo.remote_refs(r)
    if refs.get('refs/tags/' + plan['tag']) != plan['old']:
        raise BfError(FAILED, f"the tag {plan['tag']} did not arrive on {r}: {plan['branch']} was not touched")
    if refs.get('refs/heads/' + plan['branch']) != plan['old']:
        raise refused('publish', f"{plan['branch']} changed on {r} in the meantime: nothing was pushed to it", 'run the command again')
    repo.need('push', r, f"{plan['new']}:refs/heads/{plan['branch']}", code=FAILED)
    if repo.remote_refs(r).get('refs/heads/' + plan['branch']) != plan['new']:
        raise BfError(FAILED, f"{r} does not show the new {plan['branch']}: look at it by hand (the old one is tag {plan['tag']})")
    return plan
