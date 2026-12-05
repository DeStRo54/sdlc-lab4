"""Проверки через настоящий TCP/HTTP, без подмены транспорта."""

import io
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from threading import Thread

from task1.cli import Client, main
from task3.server import AuthServer
from task3.storage import Store


class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.store = Store(Path(self.directory.name) / 'auth.sqlite3')
        self.server = AuthServer(('127.0.0.1', 0), self.store)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)
        self.url = f'http://127.0.0.1:{self.server.server_port}/vulnerabilities/brute/'

    def close_server(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def test_success_cookie_headers_and_logout(self):
        client = Client(self.url)
        token = client.token()
        self.assertTrue(client.attempt('admin', '1234', token))
        client.url = self.url.replace('/vulnerabilities/brute/', '/protected/')
        status, page = client.get()
        self.assertEqual(status, 200)
        token = page.fields['user_token']
        client.url = self.url.replace('/vulnerabilities/brute/', '/logout/')
        self.assertEqual(client.get({'user_token': token})[0], 200)
        client.url = self.url.replace('/vulnerabilities/brute/', '/protected/')
        self.assertEqual(client.get()[0], 401)

    def test_bruteforcer_account_lock_over_http(self):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = main(['--url', self.url, '--charset', 'digits',
                           '--min-len', '4', '--max-len', '4', '--delay', '0'])
        self.assertEqual(result, 2, output.getvalue())
        self.assertIn('HTTP 429', output.getvalue())
        self.assertIn('попыток: 5', output.getvalue())
        self.assertEqual(self.store.authenticate('admin', '1234'), 'locked')
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT failures FROM users').fetchone()[0], 5)

    def test_security_headers_and_replayed_token(self):
        client = Client(self.url)
        with client.opener.open(self.url, timeout=3) as response:
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            self.assertEqual(response.headers['Referrer-Policy'], 'no-referrer')
            self.assertIn('HttpOnly', response.headers['Set-Cookie'])
            self.assertIn('SameSite=Strict', response.headers['Set-Cookie'])
            response.read()
        token = client.token()
        self.assertFalse(client.attempt('admin', 'wrong', token))
        with self.assertRaisesRegex(ValueError, 'HTTP 403'):
            client.attempt('admin', '1234', token)
