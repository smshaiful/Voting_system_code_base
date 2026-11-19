# Smart E-Voting Backend

This directory houses the complete Flask backend, cryptographic audit engine, database schemas, and REST APIs for the Smart E-Voting system.

## Key Modules
* `app.py`: Flask entrypoint, session management, and UI routing.
* `voting_api.py`: REST endpoints for ESP32 biometric device interactions.
* `ledger.py`: HMAC-SHA256 hash-chained immutable audit log.
* `crypto.py`: Field-level encryption (Fernet) and salted blind indexing.
* `db.py`: SQLite connection factory with WAL mode and thread safety.
* `init_db.py`: Database table setup and schema migrations.
* `results.py`: Live ballot tallying, CSV export, and election archives.
* `manage_admin.py`: CLI tool for admin credential and access management.
* `verify_ledger.py`: Tamper verification script for the audit chain.
* `check_consistency.py`: Health and sanity checking for elections and ballots.

## Running Backend Commands
Backend commands can be executed from the project root:
```bash
python backend/app.py
python backend/init_db.py
python backend/verify_ledger.py
python backend/check_consistency.py
```
Or from within the `backend/` directory:
```bash
cd backend
python app.py
```
