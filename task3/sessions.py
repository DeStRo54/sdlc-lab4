import secrets
from threading import Lock
from time import time


class Sessions:
    def __init__(self, now=time):
        self.now = now
        self.records = {}
        self.lock = Lock()

    def _prune(self):
        now = self.now()
        self.records = {sid: rec for sid, rec in self.records.items() if rec['expires'] > now}

    def _create(self, username=''):
        if len(self.records) >= 1024:
            del self.records[min(self.records, key=lambda key: self.records[key]['expires'])]
        sid = secrets.token_hex(32)
        self.records[sid] = dict(username=username, expires=self.now() + 900,
                                 token='', token_expires=0)
        return sid

    def form(self, sid):
        with self.lock:
            self._prune()
            if sid not in self.records:
                sid = self._create()
            rec = self.records[sid]
            rec.update(token=secrets.token_hex(32), token_expires=self.now() + 300)
            return sid, rec['token']

    def consume(self, sid, token):
        if not token.isascii():
            return False
        with self.lock:
            self._prune()
            rec = self.records.get(sid)
            if (not rec or not rec['token'] or rec['token_expires'] <= self.now()
                    or not secrets.compare_digest(rec['token'], token)):
                return False
            rec['token'] = ''
            return True

    def rotate(self, sid, username):
        with self.lock:
            self._prune()
            self.records.pop(sid, None)
            return self._create(username)

    def username(self, sid):
        with self.lock:
            self._prune()
            return self.records.get(sid, {}).get('username', '')

    def delete(self, sid):
        with self.lock:
            self.records.pop(sid, None)
