import argparse
import os
import sys
from pathlib import Path

# Auto-delegate to .venv python if executed with system python
root_dir = Path(__file__).resolve().parent.parent
venv_dir = root_dir / '.venv'
venv_python = venv_dir / 'bin' / 'python'
if venv_python.exists() and sys.prefix != str(venv_dir):
    os.execv(str(venv_python), [str(venv_python)] + sys.argv)

from app import create_app
import crypto
import db
import ledger


def main():
    parser = argparse.ArgumentParser(description='Verify Smart E-Voting Cryptographic Ledger & Final Seal')
    parser.add_argument('--pubkey', help='Path to Ed25519 public key pem file', default=None)
    args, unknown = parser.parse_known_args()

    app = create_app()

    with app.app_context():
        database = db.get_db()
        pubkey_path = args.pubkey

        fp = crypto.get_ed25519_public_key_fingerprint()
        print('=== Cryptographic Audit & Ledger Verification ===')
        print(f"Ed25519 Public Key Fingerprint: {fp}")
        if pubkey_path:
            print(f"Using Public Key: {pubkey_path}")
        print()

        report = ledger.verify_chain(public_key_path=pubkey_path)

        print('Chained rows         :', report['chained_rows'])
        print('Ed25519 signed rows  :', report.get('ed25519_signed_rows', 0))
        print('Legacy (pre-chain)   :', report['legacy_rows'])
        print('Anchor file OK       :', report['anchor_ok'])
        if report.get('anchor_sig_ok') is not None:
            print('Anchor Seal OK       :', report['anchor_sig_ok'], f"({report.get('anchor_sig_type', 'Ed25519')})")

        has_error = False

        if report['problems']:
            print('\nPROBLEMS FOUND IN LEDGER:')
            for p in report['problems']:
                print(' - [FAIL]', p)
            has_error = True
        else:
            print('\nLEDGER OK: Immutable hash chain and Ed25519 signatures intact.')

        # Verify Final Election Seal if election is CLOSED or seal exists
        print('\n=== Final Election Seal Verification ===')
        seal_report = ledger.verify_final_election_seal(database=database, public_key_path=pubkey_path)
        status = seal_report.get('status')
        message = seal_report.get('message', '')

        if status == 'VERIFIED':
            print('Status               : VERIFIED [OK]')
            seal_data = seal_report.get('seal_data', {})
            print(f"Total votes sealed   : {seal_data.get('total_votes')}")
            print(f"Tail hash sealed     : {seal_data.get('final_ledger_tail_hash')}")
            print(f"Closed at            : {seal_data.get('closed_at')}")
            print('Candidate tallies    :')
            for cand in seal_data.get('candidate_tallies', []):
                print(f" - #{cand['id']} {cand['name']}: {cand['votes']} vote(s)")
            print(f"Message              : {message}")
        elif status == 'MISSING':
            election = database.execute('SELECT status FROM election WHERE id = 1').fetchone()
            if election and election['status'] in ('CLOSED', 'RESULT_GENERATED'):
                print('Status               : WARNING - Election is closed but Final Seal has not been generated yet.')
            else:
                print('Status               : NOT SEALED YET (Election still in DRAFT/READY/ACTIVE phase).')
        else:
            print(f"Status               : TAMPERING DETECTED! [{status}]")
            print(f"Message              : {message}")
            has_error = True

        if has_error:
            sys.exit(1)

        print('\nSUCCESS: All cryptographic verifications passed with zero errors.')


if __name__ == '__main__':
    main()
