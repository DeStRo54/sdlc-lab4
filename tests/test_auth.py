import tempfile
import unittest
import io
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
from unittest.mock import patch
from contextlib import redirect_stdout, redirect_stderr
from email.message import Message
from urllib.parse import urlencode

from task1.cli import FormParser
from task1.cli import main as brute_main
from task3.server import Handler, FORM_PATH
from task3.sessions import Sessions
from task3.storage import Store


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(self.directory.cleanup)
        self.db = Path(self.directory.name) / 'auth.sqlite3'
        self.store = Store(self.db)
        self.sessions = Sessions()
        self.server = SimpleNamespace(store=self.store, sessions=self.sessions)

    def request(self, path, sid=''):
        handler = Handler.__new__(Handler)
        handler.server = self.server
        handler.client_address = ('127.0.0.1', 1234)
        handler.path = path
        handler.headers = {'Cookie': f'session={sid}'}
        handler.send_page = Mock()
        handler.handle_get()
        return handler.send_page.call_args.args

    def login(self, password, sid='', token=None, username='admin'):
        if token is None:
            sid, token = self.sessions.form(sid)
        query = urlencode(dict(username=username, password=password, user_token=token, Login='Login'))
        return sid, token, self.request(FORM_PATH + '?' + query, sid)

    def test_form_login_session_rotation_protected_and_logout(self):
        status, body, sid = self.request(FORM_PATH)
        self.assertEqual(status, 200)
        page = FormParser()
        page.feed(body)
        page.close()
        _, token, result = self.login('1234', sid, page.fields['user_token'])
        self.assertEqual(result[0], 200)
        new_sid = result[2]
        self.assertNotEqual(sid, new_sid)
        self.assertFalse(self.sessions.consume(sid, token))
        self.assertEqual(self.request('/protected/', sid)[0], 401)
        status, body, _ = self.request('/protected/', new_sid)
        self.assertEqual(status, 200)
        page = FormParser()
        page.feed(body)
        page.close()
        query = urlencode({'user_token': page.fields['user_token']})
        self.assertEqual(self.request('/logout/?' + query, new_sid)[0], 200)
        self.assertEqual(self.request('/protected/', new_sid)[0], 401)

    def test_token_replay_and_validation(self):
        sid, token, result = self.login('wrong')
        self.assertEqual(result[0], 401)
        self.assertEqual(self.login('1234', sid, token)[2][0], 403)
        self.assertFalse(self.sessions.consume(sid, '\u0442\u043e\u043a\u0435\u043d'))
        self.assertEqual(self.request(FORM_PATH + '?username=a&username=b')[0], 400)
        self.assertEqual(self.login('1234', username="admin' OR 1=1 --")[2][0], 401)

    def test_five_failures_survive_new_session_and_store_restart(self):
        for _ in range(4):
            self.assertEqual(self.login('wrong')[2][0], 401)
        self.assertEqual(self.login('wrong')[2][0], 429)
        self.server.store = Store(self.db)
        self.assertEqual(self.login('1234')[2][0], 429)
        self.server.store.unlock()
        self.assertEqual(self.login('1234')[2][0], 200)

    def test_parallel_attempts_cannot_bypass_lock(self):
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: self.store.authenticate('admin', 'wrong'), range(8)))
        self.assertEqual(results.count('invalid'), 4)
        self.assertEqual(results.count('locked'), 4)
        self.assertEqual(self.store.authenticate('admin', '1234'), 'locked')

    def test_ip_limit_and_expiry(self):
        for _ in range(20):
            self.assertEqual(self.store.allow_ip('test', 100), 0)
        self.assertGreater(self.store.allow_ip('test', 100), 0)
        self.assertEqual(self.store.allow_ip('test', 161), 0)

    def test_token_and_session_expiry(self):
        clock = [100.0]
        sessions = Sessions(lambda: clock[0])
        sid, token = sessions.form('')
        clock[0] += 301
        self.assertFalse(sessions.consume(sid, token))
        sid = sessions.rotate(sid, 'admin')
        clock[0] += 901
        self.assertEqual(sessions.username(sid), '')

    def test_bruteforcer_stops_at_fifth_failure_against_real_handler(self):
        sid = ['']

        class Response(io.BytesIO):
            def __init__(self, result):
                super().__init__(result[1].encode())
                self.code = result[0]
                self.headers = Message()
                self.headers['Content-Type'] = 'text/html; charset=utf-8'

        def transport(url, timeout):
            from urllib.parse import urlsplit
            parsed = urlsplit(url)
            result = self.request(parsed.path + ('?' + parsed.query if parsed.query else ''), sid[0])
            if len(result) > 2:
                sid[0] = result[2]
            return Response(result)

        output = io.StringIO()
        with patch('task1.cli.urllib.request.build_opener') as build:
            build.return_value.open.side_effect = transport
            with redirect_stdout(output), redirect_stderr(output):
                code = brute_main(['--charset', 'digits', '--min-len', '4', '--max-len', '4', '--delay', '0'])
        self.assertEqual(code, 2, output.getvalue())
        self.assertIn('HTTP 429', output.getvalue())
        self.assertIn('попыток: 5', output.getvalue())
        self.assertEqual(self.store.authenticate('admin', '1234'), 'locked')
        with self.store.connect() as db:
            self.assertEqual(db.execute('SELECT failures FROM users WHERE username=?', ('admin',)).fetchone()[0], 5)
