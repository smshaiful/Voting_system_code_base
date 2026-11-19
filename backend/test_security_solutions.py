import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import time
import uuid
from pathlib import Path

# Add backend to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))

from app import create_app
import crypto
import db
import ledger
import voting_api


def run_tests():
    print("==========================================================")
    print("RUNNING SMART E-VOTING 5 SECURITY SOLUTIONS TEST SUITE")
    print("==========================================================")

    app = create_app()

    with app.app_context():
        database = db.get_db()

        # -----------------------------------------------------------------
        # TEST 1: Ed25519 Asymmetric Digital Signature & Anchor Checkpoint
        # -----------------------------------------------------------------
        print("\n[TEST 1] Asymmetric Digital Signature (Ed25519) & External Anchor...")
        priv = crypto.get_ed25519_private_key()
        pub = crypto.get_ed25519_public_key()
        fp = crypto.get_ed25519_public_key_fingerprint()
        assert priv is not None, "Ed25519 private key missing"
        assert pub is not None, "Ed25519 public key missing"
        assert len(fp) == 64, "Public key fingerprint must be 64-char sha256 hex"

        test_msg = "ledger_block_test_hash_val_abc123"
        sig = crypto.sign_ed25519(test_msg)
        assert len(sig) == 128, f"Signature hex length should be 128, got {len(sig)}"
        assert crypto.verify_ed25519(test_msg, sig) is True, "Signature should be valid"
        assert crypto.verify_ed25519(test_msg + "_tampered", sig) is False, "Tampered message should fail"

        # Check append_audit uses Ed25519
        new_digest = ledger.append_audit('system', 'test-suite', 'TEST_ACTION', 'details_123')
        assert len(new_digest) == 64, "Digest should be 64-char sha256"

        # Verify chain with public key
        chain_report = ledger.verify_chain()
        assert chain_report['anchor_ok'] is True, "Anchor file should match tail hash"
        assert chain_report['anchor_sig_ok'] is True, "Anchor seal must verify"
        assert len(chain_report['problems']) == 0, f"Problems found: {chain_report['problems']}"

        # External Checkpoint QR
        cp = ledger.get_external_anchor_checkpoint(database)
        assert 'tail_hash' in cp and 'signature' in cp
        qr_uri = ledger.generate_qr_base64(json.dumps(cp))
        assert qr_uri.startswith('data:image/png;base64,'), "QR should be valid data URI"
        print("  -> TEST 1 PASSED: Ed25519 signatures and external anchor QR operational.")

        # -----------------------------------------------------------------
        # TEST 2: SQLite Row-Order Deanonymization & Random UUIDv4 IDs
        # -----------------------------------------------------------------
        print("\n[TEST 2] Random UUIDv4 Primary Keys & Batch Shuffling...")
        # Check votes schema has TEXT PRIMARY KEY
        col_info = database.execute("PRAGMA table_info(votes)").fetchall()
        id_col = next((c for c in col_info if c[1] == 'id'), None)
        assert id_col is not None, "votes.id missing"
        assert 'TEXT' in str(id_col[2]).upper(), f"votes.id must be TEXT, got {id_col[2]}"

        # Test batch buffer
        initial_votes = database.execute("SELECT COUNT(*) FROM votes").fetchone()[0]
        vbm = voting_api.VoteBatchManager(batch_size=5)

        # Adding 4 votes: buffer should hold them in RAM without committing
        for i in range(4):
            vbm.add_vote(1, '2026-11-20 00:00:00', database)
        assert vbm.get_pending_count() == 4, f"Buffer count should be 4, got {vbm.get_pending_count()}"
        cur_votes = database.execute("SELECT COUNT(*) FROM votes").fetchone()[0]
        assert cur_votes == initial_votes, "Votes table should NOT have received uncompleted batch"

        # Adding 5th vote: triggers auto-shuffle and commit
        flushed = vbm.add_vote(2, '2026-11-20 00:00:00', database)
        assert flushed == 5, f"Expected 5 votes flushed, got {flushed}"
        assert vbm.get_pending_count() == 0, "Buffer should be empty after flush"

        new_votes = database.execute("SELECT COUNT(*) FROM votes").fetchone()[0]
        assert new_votes == initial_votes + 5, "Votes table should have 5 new rows"

        # Verify all newly inserted IDs are valid UUIDv4 strings
        recent_ids = database.execute("SELECT id FROM votes ORDER BY rowid DESC LIMIT 5").fetchall()
        for r in recent_ids:
            uuid_str = r['id']
            val = uuid.UUID(uuid_str, version=4)
            assert str(val) == uuid_str, f"Invalid UUID: {uuid_str}"
        print("  -> TEST 2 PASSED: Batch shuffler and UUIDv4 IDs verified.")

        # -----------------------------------------------------------------
        # TEST 3: Nonce + Timestamp Replay Protection & HMAC-SHA256
        # -----------------------------------------------------------------
        print("\n[TEST 3] Sniffing & Replay Protection (Nonce + Timestamp + HMAC)...")
        # Create test device
        dev_token = "test-device-secret-key-1234567890"
        token_h = voting_api.hash_token(dev_token)
        database.execute(
            "INSERT OR REPLACE INTO devices (id, name, token_hash, token_enc, is_active) VALUES (999, 'TEST-EVM', ?, ?, 1)",
            (token_h, crypto.enc_str(dev_token))
        )
        database.commit()

        client = app.test_client()

        # Helper to create signed headers
        def make_auth_headers(token, body, ts_offset=0, nonce=None):
            if nonce is None:
                nonce = secrets.token_hex(16)
            ts = str(int(time.time() + ts_offset))
            payload = f"{nonce}|{ts}|{body}"
            sig = hmac.new(token.encode('utf-8'), payload.encode('utf-8'), hashlib.sha256).hexdigest()
            return {
                'X-Device-Token': token,
                'X-Nonce': nonce,
                'X-Timestamp': ts,
                'X-Signature': sig,
                'Content-Type': 'application/json'
            }, nonce

        # A) Valid request with fresh nonce, fresh timestamp, valid HMAC
        body = json.dumps({'fingerprint_id': 1})
        headers, test_nonce = make_auth_headers(dev_token, body, ts_offset=0)
        resp = client.post('/api/vote/start', data=body, headers=headers)
        # Fingerprint might be unknown, but device auth must NOT fail with 401
        assert resp.status_code != 401, f"Device auth failed on valid request: {resp.get_json()}"

        # B) Replay Attack: Send the exact same request with the same nonce again
        resp_replay = client.post('/api/vote/start', data=body, headers=headers)
        assert resp_replay.status_code == 401, "Server MUST reject duplicate nonce replay attack"
        data_json = resp_replay.get_json()
        assert 'Replay attack' in data_json.get('message', ''), f"Expected replay attack message, got {data_json}"

        # C) Timestamp Expiration: Request older than 30 seconds
        headers_old, _ = make_auth_headers(dev_token, body, ts_offset=-45)
        resp_old = client.post('/api/vote/start', data=body, headers=headers_old)
        assert resp_old.status_code == 401, "Server MUST reject request with expired timestamp (>30s)"
        assert 'expired' in resp_old.get_json().get('message', '').lower()

        # D) Tampered Payload: HMAC mismatch
        headers_fresh, _ = make_auth_headers(dev_token, body, ts_offset=0)
        tampered_body = json.dumps({'fingerprint_id': 2}) # modified body
        resp_tampered = client.post('/api/vote/start', data=tampered_body, headers=headers_fresh)
        assert resp_tampered.status_code == 401, "Server MUST reject request when payload is tampered"
        assert 'HMAC signature' in resp_tampered.get_json().get('message', '')

        print("  -> TEST 3 PASSED: Nonce replay, 30s window, and HMAC signatures fully enforced.")

        # -----------------------------------------------------------------
        # TEST 4: SQLite WAL, Synchronous=FULL, and Crash/Shutdown Resilience
        # -----------------------------------------------------------------
        print("\n[TEST 4] Power Failure & SQLite Durability (WAL + FULL sync)...")
        journal_mode = database.execute("PRAGMA journal_mode;").fetchone()[0]
        sync_mode = database.execute("PRAGMA synchronous;").fetchone()[0]
        fk_mode = database.execute("PRAGMA foreign_keys;").fetchone()[0]
        busy_timeout = database.execute("PRAGMA busy_timeout;").fetchone()[0]

        assert journal_mode.upper() == 'WAL', f"Expected WAL mode, got {journal_mode}"
        assert sync_mode in (2, '2', 'FULL'), f"Expected synchronous=FULL (2), got {sync_mode}"
        assert fk_mode in (1, '1'), "foreign_keys must be ON"
        assert busy_timeout in (5000, 30000), f"Expected busy timeout 5000, got {busy_timeout}"

        # Test crash/exit flush
        vbm_exit = voting_api.VoteBatchManager(batch_size=5)
        vbm_exit.add_vote(1, '2026-11-20 00:00:00', database)
        vbm_exit.add_vote(2, '2026-11-20 00:00:00', database)
        assert vbm_exit.get_pending_count() == 2
        # Emergency exit flush
        flushed_emergency = vbm_exit.flush(database, force=True)
        assert flushed_emergency == 2, f"Expected 2 flushed on exit, got {flushed_emergency}"
        assert vbm_exit.get_pending_count() == 0
        print("  -> TEST 4 PASSED: WAL mode, synchronous=FULL, and emergency flush verified.")

        # -----------------------------------------------------------------
        # TEST 5: Cryptographic Final Election Seal & Tamper Detection
        # -----------------------------------------------------------------
        print("\n[TEST 5] Final Election Seal & Tamper-Proof Detection...")
        # Generate Final Seal
        seal_pkg = ledger.generate_final_election_seal(database)
        assert seal_pkg is not None, "Final seal generation failed"
        assert 'seal_data' in seal_pkg and 'signature' in seal_pkg
        assert 'public_key_fingerprint' in seal_pkg

        # Verify Final Seal against untampered database
        verify_res = ledger.verify_final_election_seal(database)
        assert verify_res['status'] == 'VERIFIED', f"Seal verification failed: {verify_res}"

        # Tampering Simulation: Malicious Admin modifies votes table directly!
        print("  -> Simulating malicious database tampering by inserting a rogue vote...")
        rogue_uuid = str(uuid.uuid4())
        database.execute("INSERT INTO votes (id, candidate_id, created_at) VALUES (?, 1, '2026-11-20 00:00:00')", (rogue_uuid,))
        database.commit()

        # Re-verify seal: MUST detect tampering!
        tamper_res = ledger.verify_final_election_seal(database)
        assert tamper_res['status'] == 'VOTE_COUNT_MISMATCH', f"Tamper detection failed: {tamper_res}"
        print(f"  -> Detected tampering successfully: {tamper_res['message']}")

        # Clean up rogue vote
        database.execute("DELETE FROM votes WHERE id = ?", (rogue_uuid,))
        database.commit()

        # Clean up test device
        database.execute("DELETE FROM devices WHERE id = 999")
        database.commit()

        # Clean up test votes added in test 2 and 4
        # (leave database clean)
        database.execute("DELETE FROM votes")
        database.commit()

        # Regenerate seal on clean database
        ledger.generate_final_election_seal(database)
        verify_clean = ledger.verify_final_election_seal(database)
        assert verify_clean['status'] == 'VERIFIED', f"Clean seal verification failed: {verify_clean}"

        # Test PDF Report Generation with QR code
        from results import build_result_pdf, calculate_results
        election = database.execute("SELECT * FROM election WHERE id = 1").fetchone()
        results = calculate_results(database)
        pdf_buf = build_result_pdf(election, results, published_by='Admin Tester')
        pdf_bytes = pdf_buf.getvalue()
        assert len(pdf_bytes) > 1000, "PDF bytes should be generated"
        assert pdf_bytes.startswith(b'%PDF'), "PDF header should be %PDF"
        print("  -> PDF report with embedded Final Seal QR Code generated successfully.")

        print("  -> TEST 5 PASSED: Final Election Seal, tamper detection, and PDF QR verified.")

    print("\n==========================================================")
    print("ALL 5 SECURITY SOLUTIONS VERIFIED AND PASSED!")
    print("==========================================================")


if __name__ == '__main__':
    run_tests()
