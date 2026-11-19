import sqlite3
from flask import current_app, g


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(
            current_app.config['DATABASE'],
            detect_types=sqlite3.PARSE_DECLTYPES,
            timeout=30.0,
            check_same_thread=False
        )
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA journal_mode = WAL;')
        g.db.execute('PRAGMA synchronous = FULL;')
        g.db.execute('PRAGMA foreign_keys = ON;')
        g.db.execute('PRAGMA busy_timeout = 5000;')
    return g.db


def close_db(exception=None):
    db = g.pop('db', None)
    if db is not None:
        if exception is not None:
            try:
                db.rollback()
            except Exception:
                pass
        db.close()


def init_app(app):
    app.teardown_appcontext(close_db)

