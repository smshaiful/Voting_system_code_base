import atexit
import hashlib
import hmac
import os
import secrets
import signal
import sys
import threading
import uuid
from datetime import datetime, timedelta, timezone

from flask import Blueprint, request, jsonify, g

import db
import ledger

vote_bp = Blueprint('vote_api', __name__)

BATCH_SIZE = 5


class VoteBatchManager:
    """
    Cryptographic RAM Batch Shuffler:
    Buffers finalized votes in volatile server RAM in small batches (e.g. 5 votes).
    Upon reaching batch size (or election close/shutdown), items are cryptographically
    shuffled using secrets.SystemRandom().shuffle() and committed to SQLite in a single
    atomic transaction with random UUIDv4 primary keys.
    Prevents correlating arrival sequence or SQLite rowid with voter identity.
    """
    def __init__(self, batch_size=BATCH_SIZE):
        self.batch_size = batch_size
        self._lock = threading.Lock()
        self._buffer = []

    def add_vote(self, candidate_id, created_date, database=None):
        with self._lock:
            self._buffer.append({
                'candidate_id': candidate_id,
                'created_date': created_date
            })
            if len(self._buffer) >= self.batch_size:
                return self._flush_locked(database)
            return 0

    def get_pending_count(self):
        with self._lock:
            return len(self._buffer)

    def flush(self, database=None, force=True):
        with self._lock:
            if not force and len(self._buffer) < self.batch_size:
                return 0
            return self._flush_locked(database)

    def _flush_locked(self, database=None):
        items = list(self._buffer)
        self._buffer.clear()

        if items:
            secrets.SystemRandom().shuffle(items)

        should_close = False
        if database is None:
            try:
                database = db.get_db()
            except Exception:
                import sqlite3
                base_dir = os.path.dirname(os.path.abspath(__file__))
                db_path = os.environ.get('EVOTE_DATABASE', os.path.join(base_dir, 'instance', 'voting.db'))
                database = sqlite3.connect(db_path, timeout=10.0)
                database.row_factory = sqlite3.Row
                database.execute('PRAGMA journal_mode = WAL;')
                database.execute('PRAGMA synchronous = FULL;')
                database.execute('PRAGMA foreign_keys = ON;')
                database.execute('PRAGMA busy_timeout = 5000;')
                should_close = True

        total_inserted = 0
        try:
            for item in items:
                vote_uuid = str(uuid.uuid4())
                database.execute(
                    'INSERT INTO votes (id, candidate_id, created_at) VALUES (?, ?, ?)',
                    (vote_uuid, item['candidate_id'], item['created_date'])
                )
                total_inserted += 1

            # Flush legacy table vote_shuffle_pool if any rows remain
            try:
                pool_rows = database.execute(
                    'SELECT id, candidate_id, created_date FROM vote_shuffle_pool ORDER BY id'
                ).fetchall()
                if pool_rows:
                    pool_ballots = [dict(r) for r in pool_rows]
                    secrets.SystemRandom().shuffle(pool_ballots)
                    for b in pool_ballots:
                        database.execute(
                            'INSERT INTO votes (id, candidate_id, created_at) VALUES (?, ?, ?)',
                            (str(uuid.uuid4()), b['candidate_id'], b['created_date'])
                        )
                        total_inserted += 1
                    flushed_ids = [b['id'] for b in pool_ballots]
                    placeholders = ','.join('?' for _ in flushed_ids)
                    database.execute(f'DELETE FROM vote_shuffle_pool WHERE id IN ({placeholders})', flushed_ids)
            except Exception:
                pass

            database.commit()
        finally:
            if should_close:
                database.close()

        return total_inserted


vote_batch_manager = VoteBatchManager(batch_size=5)


def _emergency_exit_flush(*args, **kwargs):
    try:
        vote_batch_manager.flush(force=True)
    except Exception:
        pass


atexit.register(_emergency_exit_flush)
try:
    signal.signal(signal.SIGTERM, lambda s, f: (_emergency_exit_flush(), sys.exit(0)))
    signal.signal(signal.SIGINT, lambda s, f: (_emergency_exit_flush(), sys.exit(0)))
except Exception:
    pass


# Nonce tracking for replay protection
RECENT_NONCES = {}
NONCE_LOCK = threading.Lock()


def verify_device_nonce_and_signature(token, database):
    """
    Validates Nonce + Timestamp Replay Protection and HMAC-SHA256 signature:
    - Rejects request if timestamp is more than 30 seconds old or skewed
    - Rejects duplicate nonces (checks memory cache and used_nonces table)
    - Verifies HMAC-SHA256 signature of (nonce + '|' + timestamp + '|' + body)
    """
    nonce = request.headers.get('X-Nonce', '').strip()
    ts_header = request.headers.get('X-Timestamp', '').strip()
    sig_header = request.headers.get('X-Signature', '').strip()

    has_replay_headers = bool(nonce or ts_header or sig_header)
    strict_replay = os.environ.get('EVOTE_STRICT_REPLAY', '').lower() in ('1', 'true', 'yes')

    if not has_replay_headers:
        if strict_replay:
            return False, 'Replay protection headers (X-Nonce, X-Timestamp, X-Signature) are required.', 401
        return True, None, 200

    if not nonce or len(nonce) < 16:
        return False, 'Invalid or missing X-Nonce (128-bit hex required).', 401

    if not ts_header:
        return False, 'Missing X-Timestamp header.', 401

    if not sig_header:
        return False, 'Missing X-Signature header.', 401

    try:
        req_ts = float(ts_header)
    except (ValueError, TypeError):
        return False, 'Invalid X-Timestamp format (epoch timestamp required).', 400

    now_ts = datetime.now(timezone.utc).timestamp()
    if abs(now_ts - req_ts) > 30.0:
        return False, f'Request timestamp expired or skewed (>30s difference). Server: {int(now_ts)}, Request: {int(req_ts)}', 401

    with NONCE_LOCK:
        cutoff = now_ts - 60.0
        expired = [k for k, v in RECENT_NONCES.items() if v < cutoff]
        for k in expired:
            RECENT_NONCES.pop(k, None)

        if nonce in RECENT_NONCES:
            return False, 'Replay attack detected: duplicate nonce received.', 401
        RECENT_NONCES[nonce] = req_ts

    try:
        database.execute('DELETE FROM used_nonces WHERE created_at < ?', (cutoff,))
        existing = database.execute('SELECT 1 FROM used_nonces WHERE nonce = ?', (nonce,)).fetchone()
        if existing:
            return False, 'Replay attack detected: duplicate nonce already processed.', 401
        database.execute('INSERT INTO used_nonces (nonce, created_at) VALUES (?, ?)', (nonce, req_ts))
    except Exception:
        pass

    raw_body = request.get_data(as_text=True) or ''
    payload_to_verify = f"{nonce}|{ts_header}|{raw_body}"
    expected_sig = hmac.new(
        token.encode('utf-8'),
        payload_to_verify.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(sig_header.lower(), expected_sig.lower()):
        return False, 'Invalid request HMAC signature.', 401

    return True, None, 200


def utcnow_dt():
    return datetime.now(timezone.utc)


def utcnow_str():
    return utcnow_dt().strftime('%Y-%m-%d %H:%M:%S')


def parse_utc(value):
    return datetime.strptime(value, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)


def hash_token(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def get_device_from_request():
    token = request.headers.get('X-Device-Token')

    if not token:
        data = request.get_json(silent=True) or {}
        token = data.get('device_token')

    if not token:
        g.device_auth_error = 'Missing device token.'
        g.device_auth_code = 401
        return None

    database = db.get_db()
    device = database.execute(
        'SELECT * FROM devices WHERE token_hash = ? AND is_active = 1',
        (hash_token(token),)
    ).fetchone()

    if not device:
        g.device_auth_error = 'Invalid or inactive device token.'
        g.device_auth_code = 401
        return None

    valid, err_msg, code = verify_device_nonce_and_signature(token, database)
    if not valid:
        g.device_auth_error = err_msg
        g.device_auth_code = code
        return None

    return device


def authenticate_device():
    device = get_device_from_request()

    if device:
        database = db.get_db()
        database.execute(
            'UPDATE devices SET last_seen_at = ? WHERE id = ?',
            (utcnow_str(), device['id'])
        )
        database.commit()

    return device


def get_election(database):
    return database.execute(
        'SELECT * FROM election WHERE id = 1'
    ).fetchone()


def audit(actor_type, actor_name, action, details=''):
    ledger.append_audit(actor_type, actor_name, action, details)


def flush_shuffle_pool(database=None, min_batch=5, force=False):
    """Flushes both RAM batch buffer and any legacy table ballots."""
    return vote_batch_manager.flush(database=database, force=force)


def get_voter_by_ballot_token(database, token):
    token_hash = hash_token(token)
    # Check election_voters first
    ev = database.execute(
        '''
        SELECT v.*, ev.vote_state AS ev_state, ev.ballot_token_hash AS ev_token_hash,
               ev.ballot_opened_at AS ev_opened_at, ev.ballot_confirmed_at AS ev_confirmed_at,
               ev.election_id
        FROM election_voters ev
        JOIN voters v ON v.id = ev.voter_id
        WHERE ev.ballot_token_hash = ?
          AND ev.vote_state = 'BALLOT_OPEN'
        ''',
        (token_hash,)
    ).fetchone()
    if ev:
        row = dict(ev)
        row['vote_state'] = row['ev_state']
        row['ballot_token_hash'] = row['ev_token_hash']
        row['ballot_opened_at'] = row['ev_opened_at']
        row['ballot_confirmed_at'] = row['ev_confirmed_at']
        return row

    return database.execute(
        '''
        SELECT * FROM voters
        WHERE ballot_token_hash = ?
          AND vote_state = 'BALLOT_OPEN'
        ''',
        (token_hash,)
    ).fetchone()


def clear_voter_session(database, voter_id, token_hash=None):
    now = utcnow_str()
    if token_hash:
        database.execute(
            '''
            UPDATE election_voters
            SET vote_state = 'NOT_VOTED',
                ballot_token_hash = NULL,
                ballot_opened_at = NULL,
                ballot_confirmed_at = NULL,
                updated_at = ?
            WHERE voter_id = ?
              AND vote_state = 'BALLOT_OPEN'
              AND ballot_token_hash = ?
            ''',
            (now, voter_id, token_hash)
        )
        return database.execute(
            '''
            UPDATE voters
            SET vote_state = 'NOT_VOTED',
                ballot_token_hash = NULL,
                ballot_opened_at = NULL,
                ballot_confirmed_at = NULL,
                updated_at = ?
            WHERE id = ?
              AND vote_state = 'BALLOT_OPEN'
              AND ballot_token_hash = ?
            ''',
            (now, voter_id, token_hash)
        )
    else:
        database.execute(
            '''
            UPDATE election_voters
            SET vote_state = 'NOT_VOTED',
                ballot_token_hash = NULL,
                ballot_opened_at = NULL,
                ballot_confirmed_at = NULL,
                updated_at = ?
            WHERE voter_id = ?
              AND vote_state = 'BALLOT_OPEN'
            ''',
            (now, voter_id)
        )
        return database.execute(
            '''
            UPDATE voters
            SET vote_state = 'NOT_VOTED',
                ballot_token_hash = NULL,
                ballot_opened_at = NULL,
                ballot_confirmed_at = NULL,
                updated_at = ?
            WHERE id = ?
              AND vote_state = 'BALLOT_OPEN'
            ''',
            (now, voter_id)
        )


@vote_bp.route('/api/vote/start', methods=['POST'])
def vote_start():
    device = authenticate_device()
    if not device:
        err = getattr(g, 'device_auth_error', 'Invalid or missing device token.')
        code = getattr(g, 'device_auth_code', 401)
        return jsonify(status='error', message=err), code

    database = db.get_db()
    election = get_election(database)

    if election is None or election['status'] != 'ACTIVE':
        return jsonify(status='error', message='Election is not active.'), 400

    data = request.get_json(silent=True) or {}
    fingerprint_raw = data.get('fingerprint_id')

    try:
        fingerprint_id = int(fingerprint_raw)
    except (TypeError, ValueError):
        return jsonify(status='error', message='fingerprint_id must be an integer.'), 400

    if fingerprint_id < 0:
        return jsonify(status='error', message='fingerprint_id cannot be negative.'), 400

    voter = database.execute(
        'SELECT * FROM voters WHERE fingerprint_id = ?',
        (fingerprint_id,)
    ).fetchone()

    if voter is None:
        audit('device', device['name'], 'VOTE_START_FAILED', 'unknown fingerprint')
        database.commit()
        return jsonify(status='error', message='Fingerprint not recognized.'), 404

    # Check eligibility in election_voters for the active election
    election_id = election['id']
    election_voter = database.execute(
        'SELECT * FROM election_voters WHERE election_id = ? AND voter_id = ?',
        (election_id, voter['id'])
    ).fetchone()

    if election_voter is None:
        audit('device', device['name'], 'VOTE_START_FAILED', f'voter_id={voter["id"]} not eligible for election={election_id}')
        database.commit()
        return jsonify(
            status='error',
            message='This voter is not registered or eligible for this election.'
        ), 403

    now_dt = utcnow_dt()
    now_str = utcnow_str()

    voter_state = election_voter['vote_state']

    if voter_state == 'VOTED':
        database.commit()
        return jsonify(status='error', message='This voter has already voted in this election.'), 400

    if voter_state == 'BALLOT_OPEN':
        stale = False

        if election_voter['ballot_opened_at']:
            try:
                opened_dt = parse_utc(election_voter['ballot_opened_at'])
                stale_seconds = election['voting_duration_sec'] + 30
                stale = (now_dt - opened_dt).total_seconds() > stale_seconds
            except ValueError:
                stale = True
        else:
            stale = True

        if stale:
            clear_voter_session(database, voter['id'])
            database.commit()
            election_voter = database.execute(
                'SELECT * FROM election_voters WHERE election_id = ? AND voter_id = ?',
                (election_id, voter['id'])
            ).fetchone()
        else:
            database.commit()
            return jsonify(status='error', message='A ballot session is already open for this voter.'), 409

    if election_voter['vote_state'] != 'NOT_VOTED':
        database.commit()
        return jsonify(status='error', message='Voter cannot start a new ballot.'), 400

    ballot_token = secrets.token_urlsafe(32)
    ballot_token_hash = hash_token(ballot_token)

    database.execute(
        '''
        UPDATE election_voters
        SET vote_state = 'BALLOT_OPEN',
            ballot_token_hash = ?,
            ballot_opened_at = ?,
            ballot_confirmed_at = NULL,
            updated_at = ?
        WHERE election_id = ?
          AND voter_id = ?
          AND vote_state = 'NOT_VOTED'
        ''',
        (ballot_token_hash, now_str, now_str, election_id, voter['id'])
    )

    cursor = database.execute(
        '''
        UPDATE voters
        SET vote_state = 'BALLOT_OPEN',
            ballot_token_hash = ?,
            ballot_opened_at = ?,
            ballot_confirmed_at = NULL,
            updated_at = ?
        WHERE id = ?
          AND vote_state = 'NOT_VOTED'
        ''',
        (ballot_token_hash, now_str, now_str, voter['id'])
    )

    if cursor.rowcount == 0:
        database.commit()
        return jsonify(status='error', message='This voter has already voted or another session is active.'), 409

    candidates = database.execute(
        '''
        SELECT id, name, symbol_code
        FROM candidates
        WHERE is_active = 1
        ORDER BY id
        '''
    ).fetchall()

    if not candidates:
        clear_voter_session(database, voter['id'])
        audit('device', device['name'], 'VOTE_START_FAILED', 'no active candidates')
        database.commit()
        return jsonify(status='error', message='No active candidates available.'), 500

    audit('device', device['name'], 'VOTE_SESSION_STARTED', 'anonymous voting session')
    database.commit()

    return jsonify(
        status='ok',
        ballot_token=ballot_token,
        voting_duration_sec=election['voting_duration_sec'],
        cancel_window_sec=election['cancel_window_sec'],
        candidates=[
            {
                'id': candidate['id'],
                'name': candidate['name'],
                'symbol_code': candidate['symbol_code']
            }
            for candidate in candidates
        ]
    )


@vote_bp.route('/api/vote/confirm', methods=['POST'])
def vote_confirm():
    device = authenticate_device()
    if not device:
        err = getattr(g, 'device_auth_error', 'Invalid or missing device token.')
        code = getattr(g, 'device_auth_code', 401)
        return jsonify(status='error', message=err), code

    database = db.get_db()
    election = get_election(database)

    if election is None or election['status'] != 'ACTIVE':
        return jsonify(status='error', message='Election is not active.'), 400

    data = request.get_json(silent=True) or {}
    ballot_token = data.get('ballot_token')

    if not ballot_token:
        return jsonify(status='error', message='ballot_token is required.'), 400

    voter = get_voter_by_ballot_token(database, ballot_token)

    if voter is None:
        database.commit()
        return jsonify(status='error', message='Invalid or expired ballot token.'), 400

    now_dt = utcnow_dt()
    token_hash = hash_token(ballot_token)

    try:
        opened_dt = parse_utc(voter['ballot_opened_at'])
    except (TypeError, ValueError):
        clear_voter_session(database, voter['id'], token_hash)
        database.commit()
        return jsonify(status='error', message='Ballot session is invalid.'), 400

    deadline_dt = opened_dt + timedelta(seconds=election['voting_duration_sec'])

    if now_dt >= deadline_dt:
        clear_voter_session(database, voter['id'], token_hash)
        audit('device', device['name'], 'VOTE_SESSION_EXPIRED', 'confirm after deadline')
        database.commit()
        return jsonify(status='error', message='Voting session expired.'), 400

    if voter['ballot_confirmed_at']:
        database.commit()
        return jsonify(status='error', message='Ballot already confirmed.'), 400

    cancel_window = election['cancel_window_sec']

    if now_dt + timedelta(seconds=cancel_window) > deadline_dt:
        database.commit()
        return jsonify(
            status='error',
            message='Not enough time left to complete the cancellation window.'
        ), 400

    now_confirm = utcnow_str()
    database.execute(
        '''
        UPDATE election_voters
        SET ballot_confirmed_at = ?
        WHERE voter_id = ?
          AND vote_state = 'BALLOT_OPEN'
          AND ballot_token_hash = ?
          AND ballot_confirmed_at IS NULL
        ''',
        (now_confirm, voter['id'], token_hash)
    )

    cursor = database.execute(
        '''
        UPDATE voters
        SET ballot_confirmed_at = ?
        WHERE id = ?
          AND vote_state = 'BALLOT_OPEN'
          AND ballot_token_hash = ?
          AND ballot_confirmed_at IS NULL
        ''',
        (now_confirm, voter['id'], token_hash)
    )

    if cursor.rowcount == 0:
        database.commit()
        return jsonify(status='error', message='Unable to confirm ballot.'), 409

    audit('device', device['name'], 'VOTE_CONFIRMED', 'anonymous confirmation')
    database.commit()

    return jsonify(
        status='ok',
        final_after_seconds=cancel_window
    )


@vote_bp.route('/api/vote/cancel', methods=['POST'])
def vote_cancel():
    device = authenticate_device()
    if not device:
        err = getattr(g, 'device_auth_error', 'Invalid or missing device token.')
        code = getattr(g, 'device_auth_code', 401)
        return jsonify(status='error', message=err), code

    database = db.get_db()
    data = request.get_json(silent=True) or {}
    ballot_token = data.get('ballot_token')

    if not ballot_token:
        return jsonify(status='error', message='ballot_token is required.'), 400

    voter = get_voter_by_ballot_token(database, ballot_token)

    if voter is None:
        database.commit()
        return jsonify(status='error', message='Invalid or expired ballot token.'), 400

    token_hash = hash_token(ballot_token)
    cursor = clear_voter_session(database, voter['id'], token_hash)

    if cursor.rowcount == 0:
        database.commit()
        return jsonify(status='error', message='Unable to cancel ballot.'), 400

    audit('device', device['name'], 'VOTE_SESSION_CANCELLED', 'anonymous cancellation')
    database.commit()

    return jsonify(status='ok')


@vote_bp.route('/api/vote/final', methods=['POST'])
def vote_final():
    device = authenticate_device()
    if not device:
        err = getattr(g, 'device_auth_error', 'Invalid or missing device token.')
        code = getattr(g, 'device_auth_code', 401)
        return jsonify(status='error', message=err), code

    database = db.get_db()
    election = get_election(database)

    if election is None or election['status'] != 'ACTIVE':
        return jsonify(status='error', message='Election is not active.'), 400

    data = request.get_json(silent=True) or {}
    ballot_token = data.get('ballot_token')
    candidate_raw = data.get('candidate_id')

    if not ballot_token:
        return jsonify(status='error', message='ballot_token is required.'), 400

    try:
        candidate_id = int(candidate_raw)
    except (TypeError, ValueError):
        return jsonify(status='error', message='candidate_id must be an integer.'), 400

    candidate = database.execute(
        'SELECT * FROM candidates WHERE id = ? AND is_active = 1',
        (candidate_id,)
    ).fetchone()

    if candidate is None:
        return jsonify(status='error', message='Candidate not found or inactive.'), 400

    voter = get_voter_by_ballot_token(database, ballot_token)

    if voter is None:
        database.commit()
        return jsonify(status='error', message='Invalid or expired ballot token.'), 400

    now_dt = utcnow_dt()
    token_hash = hash_token(ballot_token)

    try:
        opened_dt = parse_utc(voter['ballot_opened_at'])
    except (TypeError, ValueError):
        clear_voter_session(database, voter['id'], token_hash)
        database.commit()
        return jsonify(status='error', message='Ballot session is invalid.'), 400

    deadline_dt = opened_dt + timedelta(seconds=election['voting_duration_sec'])

    if now_dt >= deadline_dt:
        clear_voter_session(database, voter['id'], token_hash)
        audit('device', device['name'], 'VOTE_SESSION_EXPIRED', 'final after deadline')
        database.commit()
        return jsonify(status='error', message='Voting session expired.'), 400

    if not voter['ballot_confirmed_at']:
        database.commit()
        return jsonify(status='error', message='Ballot was not confirmed before finalization.'), 400

    try:
        confirmed_dt = parse_utc(voter['ballot_confirmed_at'])
    except ValueError:
        clear_voter_session(database, voter['id'], token_hash)
        database.commit()
        return jsonify(status='error', message='Confirmation timestamp is invalid.'), 400

    final_allowed_dt = confirmed_dt + timedelta(seconds=election['cancel_window_sec'])

    if now_dt < final_allowed_dt:
        database.commit()
        return jsonify(status='error', message='Cancellation window is still active.'), 400

    # Decouple timestamps to eliminate timing correlation attacks on vote secrecy:
    # All votes and voter completion timestamps are recorded on the coarse date.
    coarse_date = now_dt.strftime('%Y-%m-%d')
    coarse_datetime = coarse_date + ' 00:00:00'

    database.execute(
        '''
        UPDATE election_voters
        SET vote_state = 'VOTED',
            ballot_token_hash = NULL,
            ballot_opened_at = NULL,
            ballot_confirmed_at = NULL,
            updated_at = ?
        WHERE voter_id = ?
          AND vote_state = 'BALLOT_OPEN'
          AND ballot_token_hash = ?
        ''',
        (coarse_datetime, voter['id'], token_hash)
    )

    cursor = database.execute(
        '''
        UPDATE voters
        SET vote_state = 'VOTED',
            ballot_token_hash = NULL,
            ballot_opened_at = NULL,
            ballot_confirmed_at = NULL,
            updated_at = ?
        WHERE id = ?
          AND vote_state = 'BALLOT_OPEN'
          AND ballot_token_hash = ?
        ''',
        (coarse_datetime, voter['id'], token_hash)
    )

    if cursor.rowcount == 0:
        database.commit()
        return jsonify(status='error', message='Vote could not be finalized.'), 409

    # Cryptographic Mix-Net: Add to volatile RAM batch buffer (size 5)
    # Automatically flushes and shuffles using secrets.SystemRandom() when reaching batch size 5,
    # or upon election close or server exit.
    flushed = vote_batch_manager.add_vote(candidate_id, coarse_datetime, database)

    audit('device', device['name'], 'VOTE_FINALIZED', f'anonymous finalized vote (batch-buffered, flushed={flushed})')
    database.commit()

    return jsonify(status='ok')


def register_vote_api(app):
    app.register_blueprint(vote_bp)
