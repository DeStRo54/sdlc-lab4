import argparse
from pathlib import Path

from .server import AuthServer
from .storage import Store


def main():
    parser = argparse.ArgumentParser(description='Защищённая авторизация, задание 3')
    parser.add_argument('command', nargs='?', choices=('serve', 'unlock'), default='serve')
    parser.add_argument('--db', type=Path, default=Path(__file__).resolve().parents[1] / 'data' / 'auth.sqlite3')
    parser.add_argument('--port', type=int, default=4281)
    parser.add_argument('--host', default='127.0.0.1', help='адрес прослушивания; 0.0.0.0 для контейнера')
    args = parser.parse_args()
    store = Store(args.db)
    if args.command == 'unlock':
        store.unlock()
        print('Учётная запись admin разблокирована. Лимит IP действует до конца минуты.')
        return
    with AuthServer((args.host, args.port), store) as server:
        print(f'Форма: http://127.0.0.1:{args.port}/vulnerabilities/brute/')
        print('Учебная запись: admin / 1234. Остановка: Ctrl+C.')
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
