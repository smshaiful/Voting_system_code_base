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


def main():
    if not crypto.encryption_enabled():
        print('ERROR: EVOTE_DATA_KEY is not set. Export it first, then run again.')
        sys.exit(1)

    app = create_app()

    with app.app_context():
        database = db.get_db()
        rows = database.execute('SELECT id, name, roll_no FROM voters').fetchall()

        changed = 0
        for r in rows:
            raw_name = crypto.dec_str(r['name'])
            raw_roll = crypto.dec_str(r['roll_no']) if r['roll_no'] else None

            database.execute(
                '''
                UPDATE voters
                SET name = ?, roll_no = ?, roll_no_idx = ?
                WHERE id = ?
                ''',
                (
                    crypto.enc_str(raw_name),
                    crypto.enc_str(raw_roll) if raw_roll else None,
                    crypto.blind_index(raw_roll) if raw_roll else None,
                    r['id']
                )
            )
            changed += 1


        database.commit()
        print(f'Encrypted {changed} voter row(s).')
        print('Keep EVOTE_DATA_KEY safe. Without it, names cannot be read again.')


if __name__ == '__main__':
    main()
