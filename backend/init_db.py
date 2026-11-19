import os
import sqlite3
import sys
import uuid
from pathlib import Path

# Auto-delegate to .venv python if executed with system python
root_dir = Path(__file__).resolve().parent.parent
venv_dir = root_dir / '.venv'
venv_python = venv_dir / 'bin' / 'python'
if venv_python.exists() and sys.prefix != str(venv_dir):
    os.execv(str(venv_python), [str(venv_python)] + sys.argv)

from werkzeug.security import generate_password_hash

from app import create_app
import db
import crypto


def migrate(database):
    # Configure persistent SQLite properties for power-failure safety and concurrent access
    database.execute('PRAGMA journal_mode = WAL;')
    database.execute('PRAGMA synchronous = FULL;')
    database.execute('PRAGMA foreign_keys = ON;')
    database.execute('PRAGMA busy_timeout = 5000;')

    steps = [
        'ALTER TABLE voters ADD COLUMN ballot_confirmed_at TEXT',
        'ALTER TABLE voters ADD COLUMN photo_file TEXT',
        'ALTER TABLE voters ADD COLUMN roll_no_idx TEXT',
        'ALTER TABLE candidates ADD COLUMN symbol_file TEXT',
        'ALTER TABLE audit_log ADD COLUMN prev_hash TEXT',
        'ALTER TABLE audit_log ADD COLUMN hash TEXT',
        'ALTER TABLE audit_log ADD COLUMN signature TEXT',
        'ALTER TABLE election ADD COLUMN final_seal_json TEXT',
        'ALTER TABLE election ADD COLUMN final_seal_sig TEXT',
        'ALTER TABLE devices ADD COLUMN token_enc TEXT',
    ]

    for sql in steps:
        try:
            database.execute(sql)
        except sqlite3.OperationalError:
            pass

    # Replay protection table for nonces
    database.execute(
        '''
        CREATE TABLE IF NOT EXISTS used_nonces (
            nonce TEXT PRIMARY KEY,
            created_at REAL NOT NULL
        )
        '''
    )

    # Migrate votes table to use UUIDv4 TEXT PRIMARY KEY if still INTEGER
    try:
        col_info = database.execute("PRAGMA table_info(votes)").fetchall()
        id_col = next((c for c in col_info if c[1] == 'id'), None)
        if id_col and 'INT' in str(id_col[2]).upper():
            # Migrate to UUID TEXT PRIMARY KEY
            existing_votes = database.execute("SELECT candidate_id, created_at FROM votes").fetchall()
            database.execute("DROP TABLE votes")
            database.execute(
                '''
                CREATE TABLE votes (
                    id TEXT PRIMARY KEY,
                    candidate_id INTEGER NOT NULL REFERENCES candidates(id),
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                '''
            )
            for v in existing_votes:
                database.execute(
                    "INSERT INTO votes (id, candidate_id, created_at) VALUES (?, ?, ?)",
                    (str(uuid.uuid4()), v[0], v[1])
                )
            database.execute("CREATE INDEX IF NOT EXISTS idx_votes_candidate ON votes(candidate_id)")
    except Exception as e:
        print(f"Votes migration note: {e}")

    database.execute(
        '''
        CREATE TABLE IF NOT EXISTS election_archives (
            id INTEGER PRIMARY KEY,
            election_title TEXT NOT NULL,
            start_at TEXT,
            end_at TEXT,
            total_votes INTEGER NOT NULL DEFAULT 0,
            result_summary TEXT,
            results_json TEXT,
            archived_by TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        '''
    )

    database.execute(
        'CREATE UNIQUE INDEX IF NOT EXISTS idx_voters_roll_idx ON voters(roll_no_idx)'
    )

    database.execute(
        '''
        CREATE TABLE IF NOT EXISTS election_voters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            election_id INTEGER NOT NULL DEFAULT 1,
            voter_id INTEGER NOT NULL REFERENCES voters(id) ON DELETE CASCADE,
            vote_state TEXT NOT NULL DEFAULT 'NOT_VOTED' CHECK (vote_state IN ('NOT_VOTED','BALLOT_OPEN','VOTED')),
            ballot_token_hash TEXT,
            ballot_opened_at TEXT,
            ballot_confirmed_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(election_id, voter_id)
        )
        '''
    )

    database.execute(
        '''
        CREATE TABLE IF NOT EXISTS vote_shuffle_pool (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            candidate_id INTEGER NOT NULL REFERENCES candidates(id),
            created_date TEXT NOT NULL,
            election_id INTEGER NOT NULL DEFAULT 1
        )
        '''
    )

    database.execute(
        'CREATE INDEX IF NOT EXISTS idx_election_voters_lookup ON election_voters(election_id, voter_id)'
    )

    # Populate election_voters for election 1 from existing voters if empty
    database.execute(
        '''
        INSERT OR IGNORE INTO election_voters (election_id, voter_id, vote_state)
        SELECT 1, id, vote_state FROM voters
        '''
    )


def main():
    app = create_app()

    with app.app_context():
        database = db.get_db()

        schema_file = Path(__file__).parent / 'schema.sql'
        database.executescript(schema_file.read_text(encoding='utf-8'))

        migrate(database)

        username = os.environ.get('EVOTE_ADMIN_USERNAME')
        password = os.environ.get('EVOTE_ADMIN_PASSWORD')

        if username and password:
            existing = database.execute(
                'SELECT id FROM admin_users WHERE username = ?',
                (username,)
            ).fetchone()

            if existing is None:
                database.execute(
                    'INSERT INTO admin_users (username, password_hash) VALUES (?, ?)',
                    (username, generate_password_hash(password))
                )
                print(f'Admin user "{username}" created.')
            else:
                print(f'Admin user "{username}" already exists.')
        else:
            print('No admin user created. Set EVOTE_ADMIN_USERNAME and EVOTE_ADMIN_PASSWORD if needed.')

        database.commit()
        print('Database initialized at:', app.config['DATABASE'])
        
        # Initialize and verify Ed25519 asymmetric keys
        crypto.get_ed25519_private_key()
        fp = crypto.get_ed25519_public_key_fingerprint()
        print('Ed25519 Public Key Fingerprint:', fp)


if __name__ == '__main__':
    main()
