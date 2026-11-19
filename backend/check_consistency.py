import os
import sys
from pathlib import Path
import sqlite3
from datetime import datetime, timezone

# Auto-delegate to .venv python if executed with system python
root_dir = Path(__file__).resolve().parent.parent
venv_dir = root_dir / '.venv'
venv_python = venv_dir / 'bin' / 'python'
if venv_python.exists() and sys.prefix != str(venv_dir):
    os.execv(str(venv_python), [str(venv_python)] + sys.argv)

from app import create_app
import db
import ledger
from voting_api import flush_shuffle_pool


def parse_utc(value):
    return datetime.strptime(value, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)


def main():
    app = create_app()

    with app.app_context():
        database = db.get_db()

        print('=== Smart E-Voting Consistency Check ===')

        try:
            election = database.execute(
                'SELECT * FROM election WHERE id = 1'
            ).fetchone()

            if election is None:
                print('ERROR: Election row missing.')
                return

            print(f"Election Title: {election['title']}")
            print(f"Election Status: {election['status']}")
            print(f"Start At: {election['start_at'] or '-'}")
            print(f"End At: {election['end_at'] or '-'}")
            print(f"Voting Duration: {election['voting_duration_sec']} sec")
            print(f"Cancel Window: {election['cancel_window_sec']} sec")
            print()

            # Flush any pending mix-net shuffle ballots
            flushed = flush_shuffle_pool(database, force=True)
            if flushed > 0:
                print(f"[Mix-Net] Flushed {flushed} pending shuffled ballot(s) into votes table.")

            voters_total = database.execute(
                'SELECT COUNT(*) FROM voters'
            ).fetchone()[0]

            election_voters_total = database.execute(
                'SELECT COUNT(*) FROM election_voters WHERE election_id = ?',
                (election['id'],)
            ).fetchone()[0]

            voters_enrolled = database.execute(
                'SELECT COUNT(*) FROM voters WHERE fingerprint_id IS NOT NULL'
            ).fetchone()[0]

            voters_voted = database.execute(
                "SELECT COUNT(*) FROM election_voters WHERE election_id = ? AND vote_state = 'VOTED'",
                (election['id'],)
            ).fetchone()[0]

            voters_ballot_open = database.execute(
                "SELECT COUNT(*) FROM election_voters WHERE election_id = ? AND vote_state = 'BALLOT_OPEN'",
                (election['id'],)
            ).fetchone()[0]

            votes_total = database.execute(
                'SELECT COUNT(*) FROM votes'
            ).fetchone()[0]


            candidates_active = database.execute(
                'SELECT COUNT(*) FROM candidates WHERE is_active = 1'
            ).fetchone()[0]

            devices_active = database.execute(
                'SELECT COUNT(*) FROM devices WHERE is_active = 1'
            ).fetchone()[0]

            admin_active = database.execute(
                'SELECT COUNT(*) FROM admin_users WHERE is_active = 1'
            ).fetchone()[0]

            pending_enrollments = database.execute(
                '''
                SELECT COUNT(*)
                FROM fingerprint_enrollments
                WHERE status = 'PENDING'
                  AND expires_at > datetime('now')
                '''
            ).fetchone()[0]

            print(f"Total master registered voters: {voters_total}")
            print(f"Eligible voters in current election: {election_voters_total}")
            print(f"Enrolled biometric voters: {voters_enrolled}")
            print(f"Voters marked VOTED in this election: {voters_voted}")
            print(f"Voters with open ballot: {voters_ballot_open}")

            print(f"Total votes: {votes_total}")
            print(f"Active candidates: {candidates_active}")
            print(f"Active devices: {devices_active}")
            print(f"Active admins: {admin_active}")
            print(f"Pending enrollments: {pending_enrollments}")
            print()

            if voters_voted == votes_total:
                print('OK: voters.vote_state VOTED count matches votes table count.')
            else:
                print('WARNING: voters.vote_state VOTED count does not match votes table count.')
                print('This may happen if votes were manually inserted or database was edited outside the app.')

            duplicate_fingerprints = database.execute(
                '''
                SELECT fingerprint_id, COUNT(*) AS c
                FROM voters
                WHERE fingerprint_id IS NOT NULL
                GROUP BY fingerprint_id
                HAVING c > 1
                '''
            ).fetchall()

            if duplicate_fingerprints:
                print('WARNING: Duplicate fingerprint_id found:')
                for row in duplicate_fingerprints:
                    print(f"  fingerprint_id={row['fingerprint_id']} count={row['c']}")
            else:
                print('OK: No duplicate fingerprint_id found.')

            orphan_votes = database.execute(
                '''
                SELECT COUNT(*)
                FROM votes v
                LEFT JOIN candidates c ON c.id = v.candidate_id
                WHERE c.id IS NULL
                '''
            ).fetchone()[0]

            if orphan_votes == 0:
                print('OK: No orphan votes found.')
            else:
                print(f'WARNING: {orphan_votes} vote(s) reference missing candidates.')

            open_sessions = database.execute(
                '''
                SELECT id, ballot_opened_at
                FROM voters
                WHERE vote_state = 'BALLOT_OPEN'
                  AND ballot_opened_at IS NOT NULL
                '''
            ).fetchall()

            now = datetime.now(timezone.utc)
            stale_ids = []

            for row in open_sessions:
                try:
                    opened_at = parse_utc(row['ballot_opened_at'])
                    age_seconds = (now - opened_at).total_seconds()

                    if age_seconds > election['voting_duration_sec'] + 30:
                        stale_ids.append(row['id'])
                except ValueError:
                    stale_ids.append(row['id'])

            if stale_ids:
                print('WARNING: Stale BALLOT_OPEN voter IDs:')
                for voter_id in stale_ids:
                    print(f'  voter_id={voter_id}')
            else:
                print('OK: No stale BALLOT_OPEN sessions detected.')

            if admin_active == 0:
                print('WARNING: No active admin user found.')

            if devices_active == 0:
                print('WARNING: No active ESP32 device token found.')

            print('\n=== Cryptographic Final Seal Check ===')
            seal_report = ledger.verify_final_election_seal(database)
            seal_status = seal_report.get('status')
            if seal_status == 'VERIFIED':
                print('OK: Final Election Seal is valid and tamper-free (Ed25519 digital signature verified).')
            elif seal_status == 'MISSING':
                if election['status'] in ('CLOSED', 'RESULT_GENERATED'):
                    print('WARNING: Election is closed but no cryptographic Final Election Seal exists yet.')
                else:
                    print('INFO: Election is not closed yet (Final Seal is generated upon closure).')
            else:
                print(f"CRITICAL WARNING: Final Election Seal verification failed! [{seal_status}]: {seal_report.get('message')}")

        except sqlite3.OperationalError as exc:
            print(f'Database error: {exc}')
            print('Run init_db.py and ensure all Phase 2/3/4 migrations are complete.')


if __name__ == '__main__':
    main()
