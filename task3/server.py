"""Локальный учебный сервер; GET-протокол сохранён по условию задания."""

import html
import sqlite3
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from time import time
from urllib.parse import parse_qs, urlsplit

from argon2.exceptions import VerificationError, InvalidHashError

from .sessions import Sessions

FORM_PATH = '/vulnerabilities/brute/'


def login_form(token):
    return ('<h1>Вход</h1><form method="get" action="' + FORM_PATH + '">'
            '<label>Логин <input name="username" required maxlength="64"></label>'
            '<label>Пароль <input name="password" type="password" required maxlength="1024"></label>'
            f'<input type="hidden" name="user_token" value="{token}">'
            '<button name="Login" value="Login">Войти</button></form>')


class AuthServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, store):
        self.store = store
        self.sessions = Sessions()
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *args):
        # Не записываем URL с паролем и токеном.
        pass

    def send_page(self, status, body, sid=None, retry=None):
        content = ('<!doctype html><html lang="ru"><meta charset="utf-8">'
                   '<title>Защищённая авторизация</title><body>' + body + '</body></html>').encode()
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(content)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if sid is not None:
            self.send_header('Set-Cookie', f'session={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={900 if sid else 0}')
        if retry:
            self.send_header('Retry-After', str(retry))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        try:
            self.handle_get()
        except (sqlite3.Error, VerificationError, InvalidHashError):
            self.send_page(503, 'Хранилище недоступно. Вход закрыт.')

    def handle_get(self):
        if len(self.path) > 8192:
            return self.send_page(414, 'Слишком длинный URL.')
        address = urlsplit(self.path)
        try:
            params = parse_qs(address.query, keep_blank_values=True, max_num_fields=8)
        except ValueError:
            return self.send_page(400, 'Некорректные параметры.')
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get('Cookie', ''))
        except CookieError:
            pass
        sid = cookie['session'].value if 'session' in cookie else ''
        sessions = self.server.sessions
        if address.path in ('/', FORM_PATH) and not params:
            sid, token = sessions.form(sid)
            return self.send_page(200, login_form(token), sid)
        if address.path == '/protected/' and not params:
            username = sessions.username(sid)
            if not username:
                return self.send_page(401, 'Требуется вход.')
            sid, token = sessions.form(sid)
            return self.send_page(200, f'<h1>Личный кабинет: {html.escape(username)}</h1>'
                                  '<form action="/logout/" method="get">'
                                  f'<input type="hidden" name="user_token" value="{token}">'
                                  '<button>Выйти</button></form>', sid)
        if address.path == '/logout/':
            if set(params) != {'user_token'} or len(params['user_token']) != 1:
                return self.send_page(400, 'Некорректные параметры.')
            if not sessions.consume(sid, params['user_token'][0]):
                return self.send_page(403, 'Недействительный токен.')
            sessions.delete(sid)
            return self.send_page(200, '<a href="/">Войти</a>', '')
        if address.path != FORM_PATH:
            return self.send_page(404, 'Страница не найдена.')
        retry = self.server.store.allow_ip(self.client_address[0], time())
        if retry:
            return self.send_page(429, 'Превышен лимит попыток с этого IP.', retry=retry)
        if set(params) != {'username', 'password', 'user_token', 'Login'} or any(len(v) != 1 for v in params.values()):
            return self.send_page(400, 'Некорректные параметры.')
        username, password, token = (params[key][0] for key in ('username', 'password', 'user_token'))
        if (not 1 <= len(username.encode()) <= 64 or not 1 <= len(password.encode()) <= 1024
                or len(token) > 128 or not token.isascii() or params['Login'] != ['Login']):
            return self.send_page(400, 'Некорректные параметры.')
        if not sessions.consume(sid, token):
            return self.send_page(403, 'Недействительный или отсутствующий user_token.')
        result = self.server.store.authenticate(username, password)
        if result == 'locked':
            return self.send_page(429, 'Вход заблокирован. Обратитесь к администратору.')
        if result == 'invalid':
            return self.send_page(401, 'Username and/or password incorrect.')
        sid = sessions.rotate(sid, username)
        self.send_page(200, f'<h1>Welcome to the password protected area {html.escape(username)}</h1>'
                       '<a href="/protected/">Личный кабинет</a>', sid)
