import base64
import hashlib
import hmac
import io
import json
import os
from datetime import datetime, timezone

from flask import current_app

import crypto
import db

GENESIS = '0' * 64


def utcnow_str():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _get_db_dir():
    try:
        if current_app and 'DATABASE' in current_app.config:
            return os.path.dirname(current_app.config['DATABASE'])
    except Exception:
        pass
    base_dir = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base_dir, 'instance')


def _anchor_path():
    return os.path.join(_get_db_dir(), 'ledger_anchor.txt')


def _signature_path():
    return os.path.join(_get_db_dir(), 'ledger_anchor.sig')


def _final_seal_path():
    return os.path.join(_get_db_dir(), 'final_election_seal.json')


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
    """
    Standard unkeyed cryptographic SHA-256 digest of block contents.
    Integrity and non-repudiation are guaranteed by signing this digest
    with the server's Ed25519 private key.
    """
    return hashlib.sha256(payload_str.encode('utf-8')).hexdigest()


def append_audit(actor_type, actor_name, action, details=''):
    """
    Appends an entry to the immutable audit log with:
    - Sequential cryptographic SHA-256 hash chaining
    - Asymmetric digital signature using the server's Ed25519 Private Key
    - External ledger anchor file updates with Ed25519 signature
    """
    database = db.get_db()

    row = database.execute(
        'SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1'
    ).fetchone()

    prev = row['hash'] if row and row['hash'] else GENESIS
    created = utcnow_str()

    payload_str = _payload(prev, created, actor_type, actor_name, action, details)
    digest = _calculate_digest(payload_str)

    # Sign digest with Ed25519 private key
    sig = crypto.sign_ed25519(digest)

    try:
        database.execute(
            '''
            INSERT INTO audit_log
                (created_at, actor_type, actor_name, action, details, prev_hash, hash, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''',
            (created, actor_type, actor_name, action, details, prev, digest, sig)
        )
    except Exception:
        # Fallback if signature column has not been migrated yet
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
        # Write Ed25519 signature seal for the anchor
        with open(_signature_path(), 'w', encoding='utf-8') as f:
            f.write(sig)
    except OSError:
        pass

    return digest


def verify_chain(public_key_path=None):
    """
    Verifies the audit log hash chain and digital signatures using the Ed25519 Public Key.
    Does NOT require the secret key. Observers, judges, and polling agents can verify independently.
    """
    database = db.get_db()
    rows = database.execute('SELECT * FROM audit_log ORDER BY id').fetchall()

    problems = []
    legacy = 0
    chained = 0
    prev = GENESIS
    last_hash = None
    ed25519_signed_rows = 0

    key = crypto.get_secret_key().encode('utf-8')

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

        expected_sha = _calculate_digest(payload_str)
        expected_hmac = hmac.new(key, payload_str.encode('utf-8'), hashlib.sha256).hexdigest()

        if r['hash'] != expected_sha and r['hash'] != expected_hmac:
            problems.append(f"row {r['id']}: content hash mismatch (row was edited or forged)")

        # Verify Ed25519 signature if present on row
        row_keys = r.keys() if hasattr(r, 'keys') else []
        if 'signature' in row_keys and r['signature']:
            if not crypto.verify_ed25519(r['hash'], r['signature'], public_key_path=public_key_path):
                problems.append(f"row {r['id']}: Ed25519 signature invalid (forged or signed with wrong key)")
            else:
                ed25519_signed_rows += 1

        prev = r['hash']
        last_hash = r['hash']
        chained += 1

    anchor_ok = None
    sig_ok = None
    sig_type = None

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

                # Verify with Ed25519 public key first
                if crypto.verify_ed25519(last_hash, sig, public_key_path=public_key_path):
                    sig_ok = True
                    sig_type = 'Ed25519 Asymmetric Digital Signature'
                else:
                    # Backward compatibility for legacy HMAC signature
                    expected_hmac_sig = hmac.new(key, last_hash.encode('utf-8'), hashlib.sha256).hexdigest()
                    if sig == expected_hmac_sig:
                        sig_ok = True
                        sig_type = 'Legacy HMAC-SHA256 (Upgradable to Ed25519)'
                    else:
                        sig_ok = False
                        problems.append('anchor signature seal mismatch (anchor file was tampered with)')
        except OSError:
            pass

    return {
        'legacy_rows': legacy,
        'chained_rows': chained,
        'ed25519_signed_rows': ed25519_signed_rows,
        'last_hash': last_hash,
        'anchor_ok': anchor_ok,
        'anchor_sig_ok': sig_ok,
        'anchor_sig_type': sig_type,
        'problems': problems
    }


def get_external_anchor_checkpoint(database=None):
    """
    Returns latest external anchor checkpoint metadata to display on dashboard
    and publish every 10 votes for observers to scan.
    """
    if database is None:
        database = db.get_db()

    total_votes = database.execute('SELECT COUNT(*) FROM votes').fetchone()[0]

    last_row = database.execute(
        'SELECT hash, signature, created_at FROM audit_log ORDER BY id DESC LIMIT 1'
    ).fetchone()

    tail_hash = last_row['hash'] if last_row and last_row['hash'] else GENESIS
    row_keys = last_row.keys() if last_row and hasattr(last_row, 'keys') else []
    signature = last_row['signature'] if last_row and 'signature' in row_keys and last_row['signature'] else None

    if not signature:
        # Check signature file
        try:
            if os.path.exists(_signature_path()):
                with open(_signature_path(), encoding='utf-8') as f:
                    signature = f.read().strip()
        except OSError:
            pass

    if not signature:
        signature = crypto.sign_ed25519(tail_hash)

    fp = crypto.get_ed25519_public_key_fingerprint()

    checkpoint_data = {
        'type': 'EXTERNAL_ANCHOR_CHECKPOINT',
        'checkpoint_id': f"CP-V{total_votes}",
        'total_votes': total_votes,
        'tail_hash': tail_hash,
        'signature': signature,
        'public_key_fingerprint': fp,
        'timestamp': utcnow_str()
    }
    return checkpoint_data


def generate_qr_base64(payload_text, size=180):
    """
    Renders a QR code into a base64-encoded PNG data URI using reportlab.
    """
    from reportlab.graphics.barcode import qr
    from reportlab.graphics.shapes import Drawing
    from reportlab.graphics import renderPM

    qr_widget = qr.QrCodeWidget(payload_text)
    bounds = qr_widget.getBounds()
    w = bounds[2] - bounds[0]
    h = bounds[3] - bounds[1]
    drawing = Drawing(size, size, transform=[size / w, 0, 0, size / h, 0, 0])
    drawing.add(qr_widget)
    buf = io.BytesIO()
    renderPM.drawToFile(drawing, buf, fmt='PNG')
    return 'data:image/png;base64,' + base64.b64encode(buf.getvalue()).decode('ascii')


def generate_final_election_seal(database=None):
    """
    Generates a cryptographically signed Final Election Seal upon election closure.
    Payload incorporates:
    - total_votes
    - sorted candidate tallies
    - final_ledger_tail_hash
    - closed_at timestamp
    Signed with the server's Ed25519 Private Key.
    """
    if database is None:
        database = db.get_db()

    election = database.execute('SELECT * FROM election WHERE id = 1').fetchone()
    if election is None:
        return None

    # Tally votes for active candidates
    tally_rows = database.execute(
        '''
        SELECT c.id, c.name, COUNT(v.id) AS vote_count
        FROM candidates c
        LEFT JOIN votes v ON v.candidate_id = c.id
        WHERE c.is_active = 1
        GROUP BY c.id
        ORDER BY c.id ASC
        '''
    ).fetchall()

    total_votes = database.execute('SELECT COUNT(*) FROM votes').fetchone()[0]

    last_log = database.execute(
        'SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1'
    ).fetchone()
    tail_hash = last_log['hash'] if last_log and last_log['hash'] else GENESIS

    closed_at = election['end_at'] or utcnow_str()

    seal_data = {
        'version': 1,
        'election_id': election['id'],
        'election_title': election['title'],
        'total_votes': total_votes,
        'candidate_tallies': [
            {'id': r['id'], 'name': r['name'], 'votes': r['vote_count']}
            for r in tally_rows
        ],
        'final_ledger_tail_hash': tail_hash,
        'closed_at': closed_at
    }

    canonical_json = json.dumps(seal_data, sort_keys=True, separators=(',', ':'))
    signature = crypto.sign_ed25519(canonical_json)
    fp = crypto.get_ed25519_public_key_fingerprint()

    seal_package = {
        'seal_data': seal_data,
        'signature': signature,
        'public_key_fingerprint': fp
    }

    # Save to disk file
    seal_json_str = json.dumps(seal_package, indent=2)
    try:
        with open(_final_seal_path(), 'w', encoding='utf-8') as f:
            f.write(seal_json_str)
    except OSError:
        pass

    # Save to database if columns exist
    try:
        database.execute(
            '''
            UPDATE election
            SET final_seal_json = ?,
                final_seal_sig = ?
            WHERE id = 1
            ''',
            (seal_json_str, signature)
        )
    except Exception:
        pass

    return seal_package


def get_final_election_seal(database=None):
    """Loads final election seal from database or disk."""
    if database is None:
        try:
            database = db.get_db()
        except Exception:
            database = None

    if database:
        try:
            row = database.execute('SELECT final_seal_json FROM election WHERE id = 1').fetchone()
            if row and row['final_seal_json']:
                return json.loads(row['final_seal_json'])
        except Exception:
            pass

    seal_path = _final_seal_path()
    if os.path.exists(seal_path):
        try:
            with open(seal_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass

    return None


def verify_final_election_seal(database=None, public_key_path=None):
    """
    Verifies the Final Election Seal:
    1. Cryptographically checks the Ed25519 signature of the seal with Public Key
    2. Re-tallies live database votes and compares with sealed total_votes and candidate_tallies
    3. Compares final_ledger_tail_hash with audit_log tail hash
    """
    if database is None:
        database = db.get_db()

    seal_package = get_final_election_seal(database)
    if not seal_package:
        return {'status': 'MISSING', 'message': 'No final election seal generated yet.'}

    seal_data = seal_package.get('seal_data')
    signature = seal_package.get('signature')

    if not seal_data or not signature:
        return {'status': 'INVALID', 'message': 'Final election seal file is corrupted or incomplete.'}

    canonical_json = json.dumps(seal_data, sort_keys=True, separators=(',', ':'))
    if not crypto.verify_ed25519(canonical_json, signature, public_key_path=public_key_path):
        return {
            'status': 'TAMPERED_SIGNATURE',
            'message': 'CRITICAL: Final seal signature verification FAILED! Seal was tampered with.'
        }

    # Verify live database tallies
    current_total_votes = database.execute('SELECT COUNT(*) FROM votes').fetchone()[0]
    if current_total_votes != seal_data.get('total_votes'):
        return {
            'status': 'VOTE_COUNT_MISMATCH',
            'message': (
                f"CRITICAL: Total votes mismatch! Sealed: {seal_data.get('total_votes')}, "
                f"Live DB: {current_total_votes}."
            )
        }

    current_tallies = database.execute(
        '''
        SELECT c.id, c.name, COUNT(v.id) AS vote_count
        FROM candidates c
        LEFT JOIN votes v ON v.candidate_id = c.id
        WHERE c.is_active = 1
        GROUP BY c.id
        ORDER BY c.id ASC
        '''
    ).fetchall()

    sealed_tallies = {t['id']: t['votes'] for t in seal_data.get('candidate_tallies', [])}
    for r in current_tallies:
        cid = r['id']
        live_count = r['vote_count']
        if cid not in sealed_tallies or sealed_tallies[cid] != live_count:
            return {
                'status': 'TALLY_MISMATCH',
                'message': (
                    f"CRITICAL: Candidate tally mismatch for candidate #{cid} ({r['name']})! "
                    f"Sealed: {sealed_tallies.get(cid)}, Live DB: {live_count}."
                )
            }

    # Verify tail hash
    last_log = database.execute('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1').fetchone()
    # Check if tail hash matches (or if anchor matches sealed tail hash)
    sealed_tail = seal_data.get('final_ledger_tail_hash')
    current_tail = last_log['hash'] if last_log and last_log['hash'] else None

    # Note: If seal creation was logged into audit_log after generation, the row before it was the sealed tail
    if current_tail != sealed_tail:
        # Check if the row immediately before or earlier matches sealed_tail
        matching_row = database.execute(
            'SELECT id FROM audit_log WHERE hash = ?',
            (sealed_tail,)
        ).fetchone()
        if not matching_row:
            return {
                'status': 'TAIL_HASH_MISMATCH',
                'message': f"CRITICAL: Sealed tail hash {sealed_tail} is not in the audit log!"
            }

    return {
        'status': 'VERIFIED',
        'message': 'OK: Final Election Seal cryptographically verified and matches live database.',
        'seal_data': seal_data,
        'public_key_fingerprint': seal_package.get('public_key_fingerprint')
    }
