"""A command that comes over ssh can lose its connection after it began. So that nobody has to guess whether it ran, each changing
command carries an id. The controller keeps what it answered under state/requests/<id>.json: the same id is never run a second time,
it only gets the same answer again.

On the machine that sends, state/unanswered.json remembers for an hour the ids whose answer was lost, so that typing the same command
again is safe as well.
"""
import hashlib
import json
import os
import re
import sys
import time
import uuid

from . import jobs
from .core import BfError, FAILED, USAGE, read_json, utc, write_atomic

KEEP_DAYS, REMEMBER_SECONDS, LONGEST = 7, 3600, 400000


# ---------------------------------------------------------------- on the controller
class Kept:
    """Standard output that also keeps the text, and that a lost connection does not stop."""
    def __init__(self, stream, into, tag):
        self.stream, self.into, self.tag = stream, into, tag

    def write(self, s):
        self.into.append((self.tag, s))
        try:
            self.stream.write(s)
        except (OSError, ValueError):
            pass
        return len(s)

    def flush(self):
        try:
            self.stream.flush()
        except (OSError, ValueError):
            pass

    def isatty(self):
        return False


class Request:
    def __init__(self, cfg, rid, command):
        if not re.fullmatch('[0-9a-f]{32}', rid):
            raise BfError(USAGE, '--request is an id made by bf itself')
        self.file, self.command, self.said = os.path.join(cfg.state, 'requests', rid + '.json'), command, []

    def is_new(self):
        """True once per id, also when two connections bring it at the same moment."""
        d = os.path.dirname(self.file)
        os.makedirs(d, mode=0o700, exist_ok=True)
        for f in os.listdir(d):
            f = os.path.join(d, f)
            try:
                if time.time() - os.path.getmtime(f) > KEEP_DAYS * 86400:
                    os.unlink(f)
            except OSError:
                pass
        try:
            os.close(os.open(self.file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        except FileExistsError:
            return False
        me = jobs.processes().get(os.getpid(), {})
        self.save(at=utc(), command=self.command, pid=os.getpid(), ticks=me.get('ticks'), jobs=[])
        sys.stdout, sys.stderr = Kept(sys.stdout, self.said, 'out'), Kept(sys.stderr, self.said, 'err')
        return True

    def save(self, **k):
        self.rec = {**getattr(self, 'rec', {}), **k}
        write_atomic(self.file, json.dumps(self.rec) + '\n')

    def started(self, jid):
        self.save(jobs=self.rec['jobs'] + [jid])

    def end(self, code):
        self.save(code=code, **{t: ''.join(s for k, s in self.said if k == t)[-LONGEST:] for t in ('out', 'err')})
        return code

    def again(self):
        """The id was here before: waits for the end of the first run. -> its record, or None when that run died without an answer."""
        empty = time.monotonic() + 10
        while True:
            try:
                self.rec = read_json(self.file)
            except (OSError, ValueError):                          # the first one is writing it right now
                if time.monotonic() > empty:
                    raise BfError(FAILED, 'the record of this request cannot be read, so it is unknown whether it ran', 'look at bf jobs') from None
                time.sleep(.1)
                continue
            if self.rec['command'] != self.command:
                raise BfError(USAGE, 'this request id belongs to another command')
            if 'code' in self.rec:
                return self.rec
            procs = jobs.processes()
            if procs and not jobs.alive(self.rec, procs):
                last = read_json(self.file)                         # it may have ended between the two looks
                return last if 'code' in last else None
            time.sleep(.5)


# ---------------------------------------------------------------- on the machine that sends
class Unanswered:
    def __init__(self, cfg, side, argv, data):
        self.file = os.path.join(cfg.state, 'unanswered.json')
        self.key = hashlib.sha256(json.dumps([side, argv, hashlib.sha256(data or b'').hexdigest()]).encode()).hexdigest()
        old = self.all().get(self.key)
        self.repeats = old['at'] if old else None
        self.id = old['id'] if old else uuid.uuid4().hex

    def all(self):
        try:
            d = read_json(self.file)
            return {k: v for k, v in d.items() if time.time() - v['time'] < REMEMBER_SECONDS and re.fullmatch('[0-9a-f]{32}', v['id'])}
        except (OSError, ValueError, AttributeError, KeyError, TypeError):
            return {}

    def lost(self):
        write_atomic(self.file, json.dumps({**self.all(), self.key: dict(id=self.id, at=utc(), time=time.time())}) + '\n')

    def answered(self):
        d = self.all()
        if d.pop(self.key, None):
            write_atomic(self.file, json.dumps(d) + '\n')
