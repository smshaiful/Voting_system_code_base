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
import db
import ledger


app = create_app()

with app.app_context():
    report = ledger.verify_chain()

    print('Chained rows      :', report['chained_rows'])
    print('Legacy (pre-chain):', report['legacy_rows'])
    print('Anchor file OK    :', report['anchor_ok'])
    if report.get('anchor_sig_ok') is not None:
        print('Anchor Seal OK    :', report['anchor_sig_ok'])

    if report['problems']:
        print('PROBLEMS FOUND:')
        for p in report['problems']:
            print(' -', p)
        sys.exit(1)

    print('LEDGER OK: hash chain intact.')
