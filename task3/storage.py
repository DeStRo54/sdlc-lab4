"""Пользователи, блокировки и лимиты IP в SQLite."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError


class Store:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
        self.dummy = self.hasher.hash('nonexistent-user')
        with self.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
                    failures INTEGER NOT NULL DEFAULT 0,
                    locked INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS ip_limits (
                    ip TEXT PRIMARY KEY, started REAL NOT NULL, attempts INTEGER NOT NULL);
            ''')
            db.execute('INSERT OR IGNORE INTO users(username, password_hash) VALUES (?, ?)',
                       ('admin', self.hasher.hash('1234')))

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            with db:
                yield db
        finally:
            db.close()

    def authenticate(self, username, password):
        with self.connect() as db:
            # Сериализация чтения, проверки и изменения счётчика ошибок.
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT password_hash, failures, locked FROM users WHERE username=?',
                             (username,)).fetchone()
            if row and row[2]:
                return 'locked'
            try:
                self.hasher.verify(row[0] if row else self.dummy, password)
                valid = True
            except VerifyMismatchError:
                valid = False
            if not row:
                return 'invalid'
            if valid:
                db.execute('UPDATE users SET failures=0 WHERE username=?', (username,))
                return 'success'
            failures = row[1] + 1
            db.execute('UPDATE users SET failures=?, locked=? WHERE username=?',
                       (failures, int(failures >= 5), username))
            return 'locked' if failures >= 5 else 'invalid'

    def allow_ip(self, ip, now):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM ip_limits WHERE started<=?', (now - 60,))
            row = db.execute('SELECT started, attempts FROM ip_limits WHERE ip=?', (ip,)).fetchone()
            if row and row[1] >= 20:
                return max(1, int(row[0] + 60 - now) + 1)
            if row:
                db.execute('UPDATE ip_limits SET attempts=attempts+1 WHERE ip=?', (ip,))
            else:
                db.execute('INSERT INTO ip_limits VALUES (?, ?, 1)', (ip, now))
            return 0

    def unlock(self, username='admin'):
        with self.connect() as db:
            result = db.execute('UPDATE users SET failures=0, locked=0 WHERE username=?', (username,))
            if result.rowcount != 1:
                raise ValueError('Пользователь не найден')
