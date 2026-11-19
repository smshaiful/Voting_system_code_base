PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS election (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    title TEXT NOT NULL DEFAULT 'General Election',
    status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','READY','ACTIVE','CLOSED','RESULT_GENERATED')),
    start_at TEXT,
    end_at TEXT,
    voting_duration_sec INTEGER NOT NULL DEFAULT 90 CHECK (voting_duration_sec BETWEEN 10 AND 600),
    cancel_window_sec INTEGER NOT NULL DEFAULT 15 CHECK (cancel_window_sec BETWEEN 0 AND 60),
    result_published_at TEXT,
    published_by_admin_id INTEGER REFERENCES admin_users(id),
    final_seal_json TEXT,
    final_seal_sig TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO election (id, title, status, voting_duration_sec, cancel_window_sec)
VALUES (1, 'General Election', 'DRAFT', 90, 15);

CREATE TABLE IF NOT EXISTS voters (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    roll_no TEXT UNIQUE,
    fingerprint_id INTEGER UNIQUE,
    vote_state TEXT NOT NULL DEFAULT 'NOT_VOTED' CHECK (vote_state IN ('NOT_VOTED','BALLOT_OPEN','VOTED')),
    ballot_token_hash TEXT,
    ballot_opened_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    symbol_code TEXT,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS votes (
    id TEXT PRIMARY KEY,
    candidate_id INTEGER NOT NULL REFERENCES candidates(id),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL UNIQUE,
    token_enc TEXT,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0,1)),
    last_seen_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor_type TEXT NOT NULL DEFAULT 'system' CHECK (actor_type IN ('system','admin','device','voter')),
    actor_name TEXT,
    action TEXT NOT NULL,
    details TEXT,
    prev_hash TEXT,
    hash TEXT,
    signature TEXT
);

CREATE TABLE IF NOT EXISTS used_nonces (
    nonce TEXT PRIMARY KEY,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS fingerprint_enrollments (
    id INTEGER PRIMARY KEY,
    voter_id INTEGER NOT NULL REFERENCES voters(id),
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','COMPLETED','CANCELLED','EXPIRED')),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TEXT
);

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
);

CREATE INDEX IF NOT EXISTS idx_voters_fingerprint ON voters(fingerprint_id);
CREATE INDEX IF NOT EXISTS idx_votes_candidate ON votes(candidate_id);
CREATE INDEX IF NOT EXISTS idx_enrollments_voter ON fingerprint_enrollments(voter_id);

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
);

CREATE TABLE IF NOT EXISTS vote_shuffle_pool (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL REFERENCES candidates(id),
    created_date TEXT NOT NULL,
    election_id INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_election_voters_lookup ON election_voters(election_id, voter_id);


