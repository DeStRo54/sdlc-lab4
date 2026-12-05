import io
import unittest
import tempfile
from argparse import Namespace
from pathlib import Path
from threading import Event
from contextlib import redirect_stdout, redirect_stderr
from email.message import Message
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from task1.cli import main, Client
from task1.cli import candidates
from task1.candidates import resolve_charset


class Response(io.BytesIO):
    def __init__(self, body, code=200):
        super().__init__(body.encode())
        self.code = code
        self.headers = Message()
        self.headers['Content-Type'] = 'text/html; charset=utf-8'


class DVWATests(unittest.TestCase):
    def test_netscape_session_cookies_with_zero_expiry(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as directory:
            cookies = Path(directory) / 'cookies.txt'
            cookies.write_text(
                '# Netscape HTTP Cookie File\n'
                '127.0.0.1\tFALSE\t/\tFALSE\t0\tPHPSESSID\ttest-session\n'
                '127.0.0.1\tFALSE\t/\tFALSE\t0\tsecurity\tlow\n'
                '127.0.0.1\tFALSE\t/\tFALSE\t1\texpired\told\n', encoding='ascii')
            with patch('task1.cli.urllib.request.build_opener') as build:
                Client('http://127.0.0.1:4280/vulnerabilities/brute/', str(cookies))
                processor = build.call_args.args[-1]
                loaded = {cookie.name: cookie for cookie in processor.cookiejar}
                self.assertEqual(set(loaded), {'PHPSESSID', 'security'})
                self.assertIsNone(loaded['PHPSESSID'].expires)
                self.assertTrue(loaded['PHPSESSID'].discard)

    def test_candidate_order_and_cancellation(self):
        args = Namespace(wordlist=None, charset='ab', min_len=1, max_len=2)
        stop = Event()
        self.assertEqual(list(candidates(args, stop)), ['a', 'b', 'aa', 'ab', 'ba', 'bb'])
        stop.set()
        self.assertEqual(list(candidates(args, stop)), [])
        self.assertEqual(resolve_charset('digits'), '0123456789')

    def test_dictionary_preserves_spaces(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as directory:
            path = Path(directory) / 'words.txt'
            path.write_bytes(b'first\r\n\n two \n')
            args = Namespace(wordlist=str(path))
            self.assertEqual(list(candidates(args, Event())), ['first', ' two '])

    def search(self, mode, charset='ab'):
        seen = []
        tokens = []
        def request(url, timeout):
            q = parse_qs(urlsplit(url).query)
            if not q:
                tokens.append(str(len(tokens) + 1))
                body = '<input name="username"><input name="password">'
                if mode == 'token':
                    body += '<input name="user_token" value="' + tokens[-1] + '">'
                return Response(body)
            seen.append(q)
            if mode in ('locked', 'redirect'):
                code = 429 if mode == 'locked' else 302
                raise HTTPError(url, code, 'error', Message(), io.BytesIO())
            if mode == 'unknown':
                return Response('database error')
            if mode == 'token':
                self.assertEqual(q['user_token'], [tokens[-1]])
            if q['password'] == ['b']:
                return Response('<h1>Welcome to the password protected area admin</h1>')
            return Response('Username and/or password incorrect.', 401 if mode == 'token' else 200)
        output = io.StringIO()
        with patch('task1.cli.urllib.request.build_opener') as build:
            build.return_value.open.side_effect = request
            with redirect_stdout(output), redirect_stderr(output):
                code = main(['--charset', charset, '--max-len', '1', '--delay', '0'])
        return code, output.getvalue(), seen

    def test_low(self):
        code, output, seen = self.search('low')
        self.assertEqual(code, 0, output)
        self.assertIn('"b"', output)
        self.assertEqual([q['password'] for q in seen], [['a'], ['b']])
        self.assertEqual(seen[0]['Login'], ['Login'])
        self.assertNotIn('user_token', seen[0])

    def test_tokens_and_401(self):
        code, output, seen = self.search('token')
        self.assertEqual(code, 0, output)
        self.assertEqual([q['user_token'] for q in seen], [['1'], ['2']])

    def test_errors_stop(self):
        for mode in ('locked', 'redirect', 'unknown'):
            with self.subTest(mode=mode):
                code, output, seen = self.search(mode)
                self.assertEqual(code, 2, output)
                self.assertEqual(len(seen), 1)

    def test_exhausted(self):
        code, output, seen = self.search('low', 'a')
        self.assertEqual(code, 0)
        self.assertIn('exhausted', output)
        self.assertEqual(len(seen), 1)
