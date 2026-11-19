import hashlib
import hmac
import os
from datetime import datetime, timezone

from flask import current_app

import crypto
import db

GENESIS = '0' * 64


def utcnow_str():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _anchor_path():
    return os.path.join(
        os.path.dirname(current_app.config['DATABASE']),
        'ledger_anchor.txt'
    )


def _signature_path():
    return os.path.join(
        os.path.dirname(current_app.config['DATABASE']),
        'ledger_anchor.sig'
    )


def _payload(prev, created, actor_type, actor_name, action, details):
    return '|'.join([
        prev or '',
        created or '',
        actor_type or '',
        actor_name or '',
        action or '',
        details or ''
    ])


def _calculate_digest(payload_str):
    key = crypto.get_secret_key().encode('utf-8')
    return hmac.new(key, payload_str.encode('utf-8'), hashlib.sha256).hexdigest()


def append_audit(actor_type, actor_name, action, details=''):
    database = db.get_db()

    row = database.execute(
        'SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1'
    ).fetchone()

    prev = row['hash'] if row and row['hash'] else GENESIS
    created = utcnow_str()

    payload_str = _payload(prev, created, actor_type, actor_name, action, details)
    digest = _calculate_digest(payload_str)

    database.execute(
        '''
        INSERT INTO audit_log
            (created_at, actor_type, actor_name, action, details, prev_hash, hash)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ''',
        (created, actor_type, actor_name, action, details, prev, digest)
    )

    try:
        with open(_anchor_path(), 'w', encoding='utf-8') as f:
            f.write(digest)
        # Write cryptographic signature seal for the anchor
        key = crypto.get_secret_key().encode('utf-8')
        sig = hmac.new(key, digest.encode('utf-8'), hashlib.sha256).hexdigest()
        with open(_signature_path(), 'w', encoding='utf-8') as f:
            f.write(sig)
    except OSError:
        pass

    return digest


def verify_chain():
    database = db.get_db()
    rows = database.execute('SELECT * FROM audit_log ORDER BY id').fetchall()

    problems = []
    legacy = 0
    chained = 0
    prev = GENESIS
    last_hash = None

    for r in rows:
        if not r['hash']:
            legacy += 1
            continue

        if chained == 0 and r['prev_hash'] != GENESIS:
            problems.append(f"row {r['id']}: first chained row does not start from genesis")
        elif chained > 0 and r['prev_hash'] != prev:
            problems.append(f"row {r['id']}: prev_hash mismatch (row deleted or inserted in middle)")

        payload_str = _payload(
            r['prev_hash'], r['created_at'], r['actor_type'],
            r['actor_name'], r['action'], r['details']
        )
        
        # Check keyed HMAC digest first, fallback to SHA-256 for backward compatibility
        expected_hmac = _calculate_digest(payload_str)
        expected_sha = hashlib.sha256(payload_str.encode('utf-8')).hexdigest()

        if r['hash'] != expected_hmac and r['hash'] != expected_sha:
            problems.append(f"row {r['id']}: content hash mismatch (row was edited or forged)")

        prev = r['hash']
        last_hash = r['hash']
        chained += 1

    anchor_ok = None
    sig_ok = None
    if last_hash is not None:
        try:
            with open(_anchor_path(), encoding='utf-8') as f:
                anchor = f.read().strip()
            anchor_ok = (anchor == last_hash)
            if not anchor_ok:
                problems.append('anchor file does not match last chain hash')
        except OSError:
            anchor_ok = False
            problems.append('anchor file missing')

        try:
            if os.path.exists(_signature_path()):
                with open(_signature_path(), encoding='utf-8') as f:
                    sig = f.read().strip()
                key = crypto.get_secret_key().encode('utf-8')
                expected_sig = hmac.new(key, last_hash.encode('utf-8'), hashlib.sha256).hexdigest()
                sig_ok = (sig == expected_sig)
                if not sig_ok:
                    problems.append('anchor signature seal mismatch (anchor file was tampered with)')
        except OSError:
            pass

    return {
        'legacy_rows': legacy,
        'chained_rows': chained,
        'last_hash': last_hash,
        'anchor_ok': anchor_ok,
        'anchor_sig_ok': sig_ok,
        'problems': problems
    }

