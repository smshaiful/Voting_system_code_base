import os
import sys
from pathlib import Path

# Auto-delegate to .venv python if executed with system python
root_dir = Path(__file__).resolve().parent.parent
venv_dir = root_dir / '.venv'
venv_python = venv_dir / 'bin' / 'python'
if venv_python.exists() and sys.prefix != str(venv_dir):
    os.execv(str(venv_python), [str(venv_python)] + sys.argv)

import sqlite3
import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask,
    jsonify,
    render_template,
    request,
    session,
    redirect,
    url_for,
    flash,
    abort,
    g
)
import json
from werkzeug.security import check_password_hash, generate_password_hash
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

import db
import crypto
import ledger
import images
import voting_api
from images import register_images
from results import register_results
from voting_api import register_vote_api


def load_env_if_missing():
    """Auto-load env.sh or .env variables if not already present in environment."""
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for filename in ('env.sh', '.env'):
        path = os.path.join(base_dir, filename)
        if os.path.exists(path):
            try:
                with open(path, 'r', encoding='utf-8') as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith('export '):
                            line = line[7:].strip()
                        if line and not line.startswith('#') and '=' in line:
                            k, v = line.split('=', 1)
                            k = k.strip()
                            v = v.strip().strip('"').strip("'")
                            v = os.path.expandvars(os.path.expanduser(v))
                            v = v.strip().strip('"').strip("'")
                            if k and not os.environ.get(k):
                                os.environ[k] = v
                break
            except Exception:
                pass


load_env_if_missing()

# In-memory IP-based rate limiting for sensitive endpoints
LOGIN_ATTEMPTS = {}


def is_ip_rate_limited(ip, max_attempts=5, window_seconds=300):
    now = datetime.now(timezone.utc).timestamp()
    attempts = [t for t in LOGIN_ATTEMPTS.get(ip, []) if now - t < window_seconds]
    LOGIN_ATTEMPTS[ip] = attempts
    return len(attempts) >= max_attempts


def record_failed_attempt(ip):
    now = datetime.now(timezone.utc).timestamp()
    LOGIN_ATTEMPTS.setdefault(ip, []).append(now)


def clear_attempts(ip):
    LOGIN_ATTEMPTS.pop(ip, None)


def utcnow_str():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def future_str(minutes):
    dt = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def hash_token(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()


def voter_view(row):

    if row is None:
        return None
    view = dict(row)
    view['name'] = crypto.dec_str(view.get('name')) or ''
    view['roll_no'] = crypto.dec_str(view.get('roll_no')) if view.get('roll_no') else None
    return view


def dashboard_data():
    database = db.get_db()
    data = {
        'db_ready': True,
        'error': None,
        'election': None,
        'voter_count': 0,
        'enrolled_voter_count': 0,
        'candidate_count': 0,
        'final_vote_count': 0,
        'audit_count': 0,
        'device_count': 0,
        'pending_enrollment_count': 0
    }

    try:
        election = database.execute(
            '''
            SELECT title, status, start_at, end_at,
                   voting_duration_sec, cancel_window_sec,
                   result_published_at
            FROM election
            WHERE id = 1
            '''
        ).fetchone()

        data['election'] = election
        data['voter_count'] = database.execute(
            'SELECT COUNT(*) AS c FROM voters'
        ).fetchone()['c']
        data['enrolled_voter_count'] = database.execute(
            'SELECT COUNT(*) AS c FROM voters WHERE fingerprint_id IS NOT NULL'
        ).fetchone()['c']
        data['candidate_count'] = database.execute(
            'SELECT COUNT(*) AS c FROM candidates WHERE is_active = 1'
        ).fetchone()['c']
        data['final_vote_count'] = database.execute(
            'SELECT COUNT(*) AS c FROM votes'
        ).fetchone()['c']
        data['audit_count'] = database.execute(
            'SELECT COUNT(*) AS c FROM audit_log'
        ).fetchone()['c']
        data['device_count'] = database.execute(
            'SELECT COUNT(*) AS c FROM devices WHERE is_active = 1'
        ).fetchone()['c']
        data['pending_enrollment_count'] = database.execute(
            '''
            SELECT COUNT(*) AS c
            FROM fingerprint_enrollments
            WHERE status = 'PENDING'
              AND expires_at > datetime('now')
            '''
        ).fetchone()['c']

        checkpoint = ledger.get_external_anchor_checkpoint(database)
        data['anchor_checkpoint'] = checkpoint
        checkpoint_json = json.dumps(checkpoint, separators=(',', ':'))
        data['anchor_qr'] = ledger.generate_qr_base64(checkpoint_json, size=180)
        data['ed25519_fingerprint'] = checkpoint.get('public_key_fingerprint')
        data['final_seal'] = ledger.get_final_election_seal(database)

    except sqlite3.OperationalError as exc:
        data['db_ready'] = False
        data['error'] = str(exc)

    return data


def create_app():
    app = Flask(__name__)

    db_path = os.environ.get('EVOTE_DATABASE')
    if not db_path:
        db_path = os.path.join(app.instance_path, 'voting.db')
    else:
        db_path = os.path.expandvars(os.path.expanduser(db_path))
        if not os.path.isabs(db_path):
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            db_path = os.path.join(base_dir, db_path)

    db_path = os.path.abspath(db_path)
    db_dir = os.path.dirname(db_path)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)


    app.config['DATABASE'] = db_path
    app.config['SECRET_KEY'] = os.environ.get(
        'EVOTE_SECRET_KEY',
        'dev-secret-change-me'
    )
    app.permanent_session_lifetime = timedelta(hours=2)

    db.init_app(app)

    register_vote_api(app)
    register_results(app)
    register_images(app)

    def get_serializer():
        return URLSafeTimedSerializer(
            app.config['SECRET_KEY'],
            salt='fingerprint-enrollment'
        )

    def audit(actor_type, actor_name, action, details=''):
        ledger.append_audit(actor_type, actor_name, action, details)

    def get_election():
        return db.get_db().execute(
            'SELECT * FROM election WHERE id = 1'
        ).fetchone()

    def get_election_safe():
        try:
            return get_election()
        except sqlite3.OperationalError:
            return None

    def can_edit_master_data(election=None):
        if election is None:
            election = get_election()
        return election is not None and election['status'] == 'DRAFT'

    def login_required(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            if not getattr(g, 'current_admin', None):
                return redirect(url_for('login', next=request.path))
            return view(*args, **kwargs)
        return wrapped_view

    def get_voter_or_404(voter_id):
        voter = db.get_db().execute(
            'SELECT * FROM voters WHERE id = ?',
            (voter_id,)
        ).fetchone()
        if voter is None:
            abort(404)
        return voter

    def get_candidate_or_404(candidate_id):
        candidate = db.get_db().execute(
            'SELECT * FROM candidates WHERE id = ?',
            (candidate_id,)
        ).fetchone()
        if candidate is None:
            abort(404)
        return candidate

    def get_device_or_404(device_id):
        device = db.get_db().execute(
            'SELECT * FROM devices WHERE id = ?',
            (device_id,)
        ).fetchone()
        if device is None:
            abort(404)
        return device

    def get_device_from_request():
        return voting_api.get_device_from_request()

    def make_enrollment_token(enrollment_id, voter_id):
        return get_serializer().dumps({
            'enrollment_id': enrollment_id,
            'voter_id': voter_id
        })

    def verify_enrollment_token(token):
        return get_serializer().loads(token, max_age=600)

    @app.before_request
    def setup_session_and_load_admin():
        if 'csrf_token' not in session:
            session['csrf_token'] = secrets.token_urlsafe(32)

        g.current_admin = None
        if 'admin_id' in session:
            try:
                admin = db.get_db().execute(
                    'SELECT * FROM admin_users WHERE id = ? AND is_active = 1',
                    (session['admin_id'],)
                ).fetchone()

                if admin:
                    g.current_admin = admin
                else:
                    session.pop('admin_id', None)
            except sqlite3.OperationalError:
                session.pop('admin_id', None)

        if request.method == 'POST' and not request.path.startswith('/api/'):
            token = request.form.get('csrf_token') or request.headers.get('X-CSRF-Token')
            if token != session.get('csrf_token'):
                abort(400)

    @app.context_processor
    def inject_globals():
        return {
            'current_admin': getattr(g, 'current_admin', None),
            'election': get_election_safe(),
            'csrf_token': session.get('csrf_token')
        }

    @app.route('/')
    def index():
        data = dashboard_data()
        return render_template('index.html', data=data)

    @app.route('/health')
    def health():
        return jsonify(
            status='ok',
            service='smart-evoting-backend',
            phase=5
        )

    @app.route('/api/status')
    def api_status():
        data = dashboard_data()

        if not data['db_ready']:
            return jsonify(
                status='error',
                message='Database not initialized. Run init_db.py.'
            ), 500

        election = data['election']
        if election is None:
            return jsonify(
                status='error',
                message='Election row missing. Re-run init_db.py.'
            ), 500

        return jsonify(
            status='ok',
            election_title=election['title'],
            election_state=election['status'],
            voting_duration_sec=election['voting_duration_sec'],
            cancel_window_sec=election['cancel_window_sec'],
            voter_count=data['voter_count'],
            enrolled_voter_count=data['enrolled_voter_count'],
            candidate_count=data['candidate_count']
        )

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        client_ip = request.remote_addr or '127.0.0.1'

        if request.method == 'POST':
            if is_ip_rate_limited(client_ip):
                flash('Too many failed login attempts. Please wait 5 minutes before trying again.', 'error')
                return render_template('login.html'), 429

            username = request.form.get('username', '').strip()
            password = request.form.get('password', '')

            if not username or not password:
                flash('Username and password are required.', 'error')
                return render_template('login.html')

            admin = db.get_db().execute(
                'SELECT * FROM admin_users WHERE username = ? AND is_active = 1',
                (username,)
            ).fetchone()

            if admin and check_password_hash(admin['password_hash'], password):
                clear_attempts(client_ip)
                session.clear()
                session['admin_id'] = admin['id']
                session['csrf_token'] = secrets.token_urlsafe(32)
                session.permanent = True

                g.current_admin = admin
                audit('admin', username, 'LOGIN', 'Admin logged in')
                db.get_db().commit()

                next_page = request.args.get('next')
                if not next_page or not next_page.startswith('/'):
                    next_page = url_for('admin_dashboard')
                return redirect(next_page)

            record_failed_attempt(client_ip)
            flash('Invalid username or password.', 'error')

        return render_template('login.html')


    @app.route('/logout', methods=['POST'])
    def logout():
        admin = getattr(g, 'current_admin', None)
        if admin:
            audit('admin', admin['username'], 'LOGOUT', 'Admin logged out')
            db.get_db().commit()

        session.clear()
        flash('Logged out.', 'success')
        return redirect(url_for('login'))

    @app.route('/admin')
    @login_required
    def admin_dashboard():
        data = dashboard_data()
        election = get_election()
        return render_template('dashboard.html', data=data, election=election)

    @app.route('/admin/election', methods=['GET', 'POST'])
    @login_required
    def election_config():
        election = get_election()
        editable = can_edit_master_data(election)

        if request.method == 'POST':
            if not editable:
                flash('Election configuration is locked after DRAFT state.', 'error')
                return redirect(url_for('election_config'))

            title = request.form.get('title', '').strip()
            duration_raw = request.form.get('voting_duration_sec', '').strip()
            cancel_raw = request.form.get('cancel_window_sec', '').strip()

            try:
                duration = int(duration_raw)
                cancel = int(cancel_raw)
            except ValueError:
                flash('Timer values must be integers.', 'error')
                return render_template(
                    'election_form.html',
                    election=election,
                    can_edit=editable
                )

            errors = []
            if len(title) < 3 or len(title) > 120:
                errors.append('Election title must be 3 to 120 characters.')
            if duration < 10 or duration > 600:
                errors.append('Voting duration must be 10 to 600 seconds.')
            if cancel < 0 or cancel > 60:
                errors.append('Cancellation window must be 0 to 60 seconds.')
            if cancel > duration:
                errors.append('Cancellation window cannot be larger than voting duration.')

            if errors:
                for error in errors:
                    flash(error, 'error')
                return render_template(
                    'election_form.html',
                    election=election,
                    can_edit=editable
                )

            database = db.get_db()
            database.execute(
                '''
                UPDATE election
                SET title = ?,
                    voting_duration_sec = ?,
                    cancel_window_sec = ?,
                    updated_at = ?
                WHERE id = 1
                ''',
                (title, duration, cancel, utcnow_str())
            )
            audit(
                'admin',
                g.current_admin['username'],
                'ELECTION_CONFIG_UPDATED',
                f'title={title}; duration={duration}; cancel={cancel}'
            )
            database.commit()

            flash('Election configuration saved.', 'success')
            return redirect(url_for('election_config'))

        return render_template(
            'election_form.html',
            election=election,
            can_edit=editable
        )

    @app.route('/admin/election/mark-ready', methods=['POST'])
    @login_required
    def election_mark_ready():
        election = get_election()
        if election['status'] != 'DRAFT':
            flash('Only DRAFT election can be marked READY.', 'error')
            return redirect(url_for('admin_dashboard'))

        database = db.get_db()
        voter_count = database.execute('SELECT COUNT(*) AS c FROM voters').fetchone()['c']
        candidate_count = database.execute(
            'SELECT COUNT(*) AS c FROM candidates WHERE is_active = 1'
        ).fetchone()['c']
        unenrolled_count = database.execute(
            'SELECT COUNT(*) AS c FROM voters WHERE fingerprint_id IS NULL'
        ).fetchone()['c']

        if voter_count == 0:
            flash('Add at least one voter before marking election READY.', 'error')
            return redirect(url_for('admin_dashboard'))

        if candidate_count == 0:
            flash('Add at least one active candidate before marking election READY.', 'error')
            return redirect(url_for('admin_dashboard'))

        database.execute(
            '''
            UPDATE election
            SET status = 'READY', updated_at = ?
            WHERE id = 1
            ''',
            (utcnow_str(),)
        )
        audit(
            'admin',
            g.current_admin['username'],
            'ELECTION_MARKED_READY',
            f'voters={voter_count}; active_candidates={candidate_count}'
        )
        database.commit()

        if unenrolled_count > 0:
            flash(
                f'Election marked READY, but {unenrolled_count} voter(s) still have no fingerprint enrollment.',
                'warning'
            )
        else:
            flash('Election marked READY.', 'success')

        return redirect(url_for('admin_dashboard'))

    @app.route('/admin/election/return-draft', methods=['POST'])
    @login_required
    def election_return_draft():
        election = get_election()
        if election['status'] != 'READY':
            flash('Only READY election can return to DRAFT.', 'error')
            return redirect(url_for('admin_dashboard'))

        database = db.get_db()
        database.execute(
            '''
            UPDATE election
            SET status = 'DRAFT', updated_at = ?
            WHERE id = 1
            ''',
            (utcnow_str(),)
        )
        audit('admin', g.current_admin['username'], 'ELECTION_RETURNED_TO_DRAFT', '')
        database.commit()

        flash('Election returned to DRAFT.', 'success')
        return redirect(url_for('admin_dashboard'))

    @app.route('/admin/election/start', methods=['POST'])
    @login_required
    def election_start():
        election = get_election()
        if election['status'] != 'READY':
            flash('Only READY election can be started.', 'error')
            return redirect(url_for('admin_dashboard'))

        database = db.get_db()
        now = utcnow_str()
        database.execute(
            '''
            UPDATE election
            SET status = 'ACTIVE',
                start_at = ?,
                updated_at = ?
            WHERE id = 1
            ''',
            (now, now)
        )
        audit('admin', g.current_admin['username'], 'ELECTION_STARTED', f'start_at={now}')
        database.commit()

        flash('Election is now ACTIVE. Master data is locked.', 'success')
        return redirect(url_for('admin_dashboard'))

    @app.route('/admin/election/close', methods=['POST'])
    @login_required
    def election_close():
        election = get_election()
        if election['status'] != 'ACTIVE':
            flash('Only ACTIVE election can be closed.', 'error')
            return redirect(url_for('admin_dashboard'))

        database = db.get_db()
        now = utcnow_str()

        # 1. Flush any pending mix-net RAM batch into SQLite
        voting_api.flush_shuffle_pool(database, force=True)

        database.execute(
            '''
            UPDATE election
            SET status = 'CLOSED',
                end_at = ?,
                updated_at = ?
            WHERE id = 1
            ''',
            (now, now)
        )
        audit('admin', g.current_admin['username'], 'ELECTION_CLOSED', f'end_at={now}')
        database.commit()

        # 2. Cryptographically generate and sign the Final Election Seal with Ed25519 Private Key
        seal = ledger.generate_final_election_seal(database)
        if seal:
            audit(
                'system',
                'election-closer',
                'FINAL_ELECTION_SEAL_CREATED',
                f'total_votes={seal["seal_data"]["total_votes"]}; tail_hash={seal["seal_data"]["final_ledger_tail_hash"]}'
            )
            database.commit()

        flash('Election closed and cryptographically sealed with Ed25519 digital signature.', 'success')
        return redirect(url_for('admin_dashboard'))

    @app.route('/admin/voters')
    @login_required
    def voters_list():
        search = request.args.get('q', '').strip()
        database = db.get_db()

        rows = database.execute('SELECT * FROM voters ORDER BY id').fetchall()
        voters = [voter_view(r) for r in rows]

        if search:
            needle = search.lower()
            voters = [
                v for v in voters
                if needle in v['name'].lower()
                or needle in (v['roll_no'] or '').lower()
            ]

        voters.sort(key=lambda v: v['name'].lower())

        election = get_election()
        election_id = election['id'] if election else 1
        ev_rows = database.execute(
            'SELECT voter_id, vote_state FROM election_voters WHERE election_id = ?',
            (election_id,)
        ).fetchall()
        election_voter_map = {r['voter_id']: r['vote_state'] for r in ev_rows}

        for v in voters:
            v['is_eligible_for_election'] = v['id'] in election_voter_map
            v['election_vote_state'] = election_voter_map.get(v['id'])

        can_edit = can_edit_master_data(election)

        return render_template(
            'voters.html',
            voters=voters,
            can_edit=can_edit,
            search=search,
            election=election,
            eligible_count=len(election_voter_map)
        )

    @app.route('/admin/election/voters/import-all', methods=['POST'])
    @login_required
    def election_voters_import_all():
        election = get_election()
        if not can_edit_master_data(election):
            flash('Voters cannot be modified after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        database = db.get_db()
        cursor = database.execute(
            '''
            INSERT OR IGNORE INTO election_voters (election_id, voter_id, vote_state)
            SELECT ?, id, 'NOT_VOTED' FROM voters
            ''',
            (election['id'],)
        )
        database.commit()
        audit('admin', g.current_admin['username'], 'ELECTION_VOTERS_IMPORTED_ALL', f'count={cursor.rowcount}')
        flash(f'All registered voters have been imported into this election ({cursor.rowcount} newly added).', 'success')
        return redirect(url_for('voters_list'))

    @app.route('/admin/election/voters/toggle/<int:voter_id>', methods=['POST'])
    @login_required
    def election_voters_toggle(voter_id):
        election = get_election()
        if not can_edit_master_data(election):
            flash('Voters cannot be modified after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        database = db.get_db()
        existing = database.execute(
            'SELECT * FROM election_voters WHERE election_id = ? AND voter_id = ?',
            (election['id'], voter_id)
        ).fetchone()

        if existing:
            if existing['vote_state'] != 'NOT_VOTED':
                flash('Cannot remove a voter who has already participated in voting.', 'error')
                return redirect(url_for('voters_list'))
            database.execute(
                'DELETE FROM election_voters WHERE election_id = ? AND voter_id = ?',
                (election['id'], voter_id)
            )
            flash('Voter removed from this election voter roll.', 'info')
        else:
            database.execute(
                'INSERT INTO election_voters (election_id, voter_id, vote_state) VALUES (?, ?, "NOT_VOTED")',
                (election['id'], voter_id)
            )
            flash('Voter assigned to this election voter roll.', 'success')

        database.commit()
        return redirect(url_for('voters_list'))

    @app.route('/admin/election/voters/clear-all', methods=['POST'])
    @login_required
    def election_voters_clear_all():
        election = get_election()
        if not can_edit_master_data(election):
            flash('Voters cannot be modified after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        database = db.get_db()
        voted_count = database.execute(
            "SELECT COUNT(*) as cnt FROM election_voters WHERE election_id = ? AND vote_state != 'NOT_VOTED'",
            (election['id'],)
        ).fetchone()['cnt']
        if voted_count > 0:
            flash('Cannot clear election voter roll because votes have already been cast.', 'error')
            return redirect(url_for('voters_list'))

        cursor = database.execute(
            'DELETE FROM election_voters WHERE election_id = ?',
            (election['id'],)
        )
        database.commit()
        audit('admin', g.current_admin['username'], 'ELECTION_VOTERS_CLEARED_ALL', f'count={cursor.rowcount}')
        flash('All voters removed from current election roll. You can now add voters individually or in bulk.', 'info')
        return redirect(url_for('voters_list'))

    @app.route('/admin/election/voters/bulk-assign', methods=['POST'])
    @login_required
    def election_voters_bulk_assign():
        election = get_election()
        if not can_edit_master_data(election):
            flash('Voters cannot be modified after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        selected_ids = request.form.getlist('voter_ids')
        action = request.form.get('bulk_action', 'assign')
        database = db.get_db()

        if action == 'assign':
            for vid in selected_ids:
                database.execute(
                    'INSERT OR IGNORE INTO election_voters (election_id, voter_id, vote_state) VALUES (?, ?, "NOT_VOTED")',
                    (election['id'], int(vid))
                )
            flash(f'{len(selected_ids)} voter(s) assigned to current election.', 'success')
        elif action == 'remove':
            for vid in selected_ids:
                database.execute(
                    'DELETE FROM election_voters WHERE election_id = ? AND voter_id = ? AND vote_state = "NOT_VOTED"',
                    (election['id'], int(vid))
                )
            flash(f'{len(selected_ids)} voter(s) removed from current election.', 'info')

        database.commit()
        return redirect(url_for('voters_list'))


    @app.route('/admin/voters/new', methods=['GET', 'POST'])
    @login_required
    def voter_new():
        election = get_election()
        if not can_edit_master_data(election):
            flash('Voters cannot be modified after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        if request.method == 'POST':
            name = request.form.get('name', '').strip()
            roll_no = request.form.get('roll_no', '').strip() or None

            if len(name) < 2 or len(name) > 120:
                flash('Voter name must be 2 to 120 characters.', 'error')
                return render_template('voter_form.html', voter=None, form_action=url_for('voter_new'))

            if roll_no and len(roll_no) > 50:
                flash('Roll number must be at most 50 characters.', 'error')
                return render_template('voter_form.html', voter=None, form_action=url_for('voter_new'))

            database = db.get_db()
            new_id = None
            photo_name = None

            try:
                cursor = database.execute(
                    '''
                    INSERT INTO voters (name, roll_no, roll_no_idx, vote_state, created_at, updated_at)
                    VALUES (?, ?, ?, 'NOT_VOTED', ?, ?)
                    ''',
                    (
                        crypto.enc_str(name),
                        crypto.enc_str(roll_no),
                        crypto.blind_index(roll_no),
                        utcnow_str(),
                        utcnow_str()
                    )
                )
                new_id = cursor.lastrowid
                database.execute(
                    'INSERT OR IGNORE INTO election_voters (election_id, voter_id, vote_state) VALUES (?, ?, "NOT_VOTED")',
                    (election['id'], new_id)
                )


                photo = request.files.get('photo')
                if photo is not None and photo.filename:
                    photo_name, photo_error = images.save_voter_photo(photo, new_id)
                    if photo_error:
                        flash(photo_error, 'warning')
                    if photo_name:
                        database.execute(
                            'UPDATE voters SET photo_file = ? WHERE id = ?',
                            (photo_name, new_id)
                        )

                audit(
                    'admin',
                    g.current_admin['username'],
                    'VOTER_CREATED',
                    f'voter_id={new_id}; name={name}; roll={roll_no or "-"}; photo={"yes" if photo_name else "no"}'
                )
                database.commit()
                flash('Voter created.', 'success')
                return redirect(url_for('voters_list'))
            except sqlite3.IntegrityError:
                if new_id is not None:
                    images.delete_record_images('voters', new_id, photo_name)
                flash('Roll number already exists.', 'error')

        return render_template('voter_form.html', voter=None, form_action=url_for('voter_new'))

    @app.route('/admin/voters/<int:voter_id>/edit', methods=['GET', 'POST'])
    @login_required
    def voter_edit(voter_id):
        election = get_election()
        if not can_edit_master_data(election):
            flash('Voters cannot be modified after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        voter = get_voter_or_404(voter_id)

        if voter['vote_state'] != 'NOT_VOTED':
            flash('This voter has already entered voting flow and cannot be edited.', 'error')
            return redirect(url_for('voters_list'))

        view = voter_view(voter)

        if request.method == 'POST':
            name = request.form.get('name', '').strip()
            roll_no = request.form.get('roll_no', '').strip() or None
            photo_file = voter['photo_file']

            if len(name) < 2 or len(name) > 120:
                flash('Voter name must be 2 to 120 characters.', 'error')
                return render_template(
                    'voter_form.html',
                    voter=view,
                    form_action=url_for('voter_edit', voter_id=voter_id)
                )

            if roll_no and len(roll_no) > 50:
                flash('Roll number must be at most 50 characters.', 'error')
                return render_template(
                    'voter_form.html',
                    voter=view,
                    form_action=url_for('voter_edit', voter_id=voter_id)
                )

            database = db.get_db()

            try:
                photo = request.files.get('photo')
                if photo is not None and photo.filename:
                    photo_name, photo_error = images.save_voter_photo(photo, voter_id)
                    if photo_error:
                        flash(photo_error, 'warning')
                    else:
                        photo_file = photo_name

                database.execute(
                    '''
                    UPDATE voters
                    SET name = ?, roll_no = ?, roll_no_idx = ?, photo_file = ?, updated_at = ?
                    WHERE id = ?
                    ''',
                    (
                        crypto.enc_str(name),
                        crypto.enc_str(roll_no),
                        crypto.blind_index(roll_no),
                        photo_file,
                        utcnow_str(),
                        voter_id
                    )
                )
                audit(
                    'admin',
                    g.current_admin['username'],
                    'VOTER_UPDATED',
                    f'id={voter_id}'
                )
                database.commit()
                flash('Voter updated.', 'success')
                return redirect(url_for('voters_list'))
            except sqlite3.IntegrityError:
                flash('Roll number already exists.', 'error')

        return render_template(
            'voter_form.html',
            voter=view,
            form_action=url_for('voter_edit', voter_id=voter_id)
        )

    @app.route('/admin/voters/<int:voter_id>/delete', methods=['POST'])
    @login_required
    def voter_delete(voter_id):
        election = get_election()
        if not can_edit_master_data(election):
            flash('Voters cannot be deleted after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        voter = get_voter_or_404(voter_id)

        if voter['vote_state'] != 'NOT_VOTED':
            flash('This voter has already entered voting flow and cannot be deleted.', 'error')
            return redirect(url_for('voters_list'))

        v_view = voter_view(voter)
        v_name = v_view['name']
        v_roll = v_view['roll_no'] or '-'

        database = db.get_db()
        database.execute(
            'DELETE FROM fingerprint_enrollments WHERE voter_id = ?',
            (voter_id,)
        )
        database.execute(
            'DELETE FROM voters WHERE id = ?',
            (voter_id,)
        )
        audit(
            'admin',
            g.current_admin['username'],
            'VOTER_DELETED',
            f'id={voter_id}; name={v_name}; roll={v_roll}'
        )
        database.commit()

        images.delete_record_images('voters', voter_id, voter['photo_file'])

        flash('Voter deleted.', 'success')
        return redirect(url_for('voters_list'))

    @app.route('/admin/voters/<int:voter_id>/enrollment')
    @login_required
    def voter_enrollment(voter_id):
        voter = get_voter_or_404(voter_id)
        election = get_election()
        can_edit = can_edit_master_data(election)

        database = db.get_db()

        database.execute(
            '''
            UPDATE fingerprint_enrollments
            SET status = 'EXPIRED'
            WHERE status = 'PENDING'
              AND expires_at <= ?
            ''',
            (utcnow_str(),)
        )
        database.commit()

        enrollment = database.execute(
            '''
            SELECT * FROM fingerprint_enrollments
            WHERE voter_id = ?
            ORDER BY id DESC
            LIMIT 1
            ''',
            (voter_id,)
        ).fetchone()

        enrollment_token = None
        if enrollment and enrollment['status'] == 'PENDING':
            enrollment_token = make_enrollment_token(enrollment['id'], voter['id'])

        return render_template(
            'enrollment.html',
            voter=voter_view(voter),
            election=election,
            enrollment=enrollment,
            enrollment_token=enrollment_token,
            can_edit=can_edit
        )

    @app.route('/admin/voters/<int:voter_id>/enrollment/start', methods=['POST'])
    @login_required
    def voter_enrollment_start(voter_id):
        election = get_election()
        if not can_edit_master_data(election):
            flash('Fingerprint enrollment is locked after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        voter = get_voter_or_404(voter_id)

        if voter['vote_state'] != 'NOT_VOTED':
            flash('Cannot enroll fingerprint after voter has entered voting flow.', 'error')
            return redirect(url_for('voter_enrollment', voter_id=voter_id))

        database = db.get_db()

        database.execute(
            '''
            UPDATE fingerprint_enrollments
            SET status = 'CANCELLED'
            WHERE status = 'PENDING'
            '''
        )

        expires_at = future_str(10)
        cursor = database.execute(
            '''
            INSERT INTO fingerprint_enrollments (voter_id, status, expires_at, created_at)
            VALUES (?, 'PENDING', ?, ?)
            ''',
            (voter_id, expires_at, utcnow_str())
        )

        audit(
            'admin',
            g.current_admin['username'],
            'ENROLLMENT_STARTED',
            f'voter_id={voter_id}; enrollment_id={cursor.lastrowid}'
        )
        database.commit()

        flash('Fingerprint enrollment started. It will expire in 10 minutes.', 'success')
        return redirect(url_for('voter_enrollment', voter_id=voter_id))

    @app.route('/admin/enrollment/<int:enrollment_id>/cancel', methods=['POST'])
    @login_required
    def enrollment_cancel(enrollment_id):
        election = get_election()
        if not can_edit_master_data(election):
            flash('Enrollment cannot be cancelled after DRAFT state.', 'error')
            return redirect(url_for('voters_list'))

        database = db.get_db()
        enrollment = database.execute(
            'SELECT * FROM fingerprint_enrollments WHERE id = ?',
            (enrollment_id,)
        ).fetchone()

        if enrollment is None:
            abort(404)

        if enrollment['status'] != 'PENDING':
            flash('Only pending enrollment can be cancelled.', 'error')
            return redirect(url_for('voter_enrollment', voter_id=enrollment['voter_id']))

        database.execute(
            '''
            UPDATE fingerprint_enrollments
            SET status = 'CANCELLED'
            WHERE id = ?
            ''',
            (enrollment_id,)
        )
        audit(
            'admin',
            g.current_admin['username'],
            'ENROLLMENT_CANCELLED',
            f'enrollment_id={enrollment_id}; voter_id={enrollment["voter_id"]}'
        )
        database.commit()

        flash('Enrollment cancelled.', 'success')
        return redirect(url_for('voter_enrollment', voter_id=enrollment['voter_id']))

    @app.route('/admin/candidates')
    @login_required
    def candidates_list():
        candidates = db.get_db().execute(
            'SELECT * FROM candidates ORDER BY name'
        ).fetchall()

        election = get_election()
        can_edit = can_edit_master_data(election)

        return render_template(
            'candidates.html',
            candidates=candidates,
            can_edit=can_edit,
            election=election
        )

    @app.route('/admin/candidates/new', methods=['GET', 'POST'])
    @login_required
    def candidate_new():
        election = get_election()
        if not can_edit_master_data(election):
            flash('Candidates cannot be modified after DRAFT state.', 'error')
            return redirect(url_for('candidates_list'))

        if request.method == 'POST':
            current_admin_password = request.form.get('current_admin_password', '')
            if not check_password_hash(g.current_admin['password_hash'], current_admin_password):
                flash('Security verification failed: Incorrect admin password.', 'error')
                return render_template(
                    'candidate_form.html',
                    candidate=None,
                    form_action=url_for('candidate_new')
                )

            name = request.form.get('name', '').strip()
            symbol_code = request.form.get('symbol_code', '').strip() or None
            is_active = 1 if request.form.get('is_active') else 0

            if len(name) < 2 or len(name) > 120:
                flash('Candidate name must be 2 to 120 characters.', 'error')
                return render_template(
                    'candidate_form.html',
                    candidate=None,
                    form_action=url_for('candidate_new')
                )

            if symbol_code and len(symbol_code) > 30:
                flash('Symbol code must be at most 30 characters.', 'error')
                return render_template(
                    'candidate_form.html',
                    candidate=None,
                    form_action=url_for('candidate_new')
                )

            database = db.get_db()
            new_id = None
            symbol_name = None

            try:
                cursor = database.execute(
                    '''
                    INSERT INTO candidates (name, symbol_code, is_active, created_at)
                    VALUES (?, ?, ?, ?)
                    ''',
                    (name, symbol_code, is_active, utcnow_str())
                )
                new_id = cursor.lastrowid

                symbol_upload = request.files.get('symbol_image')
                if symbol_upload is not None and symbol_upload.filename:
                    symbol_name, symbol_error = images.save_candidate_symbol(symbol_upload, new_id)
                    if symbol_error:
                        flash(symbol_error, 'warning')
                    if symbol_name:
                        database.execute(
                            'UPDATE candidates SET symbol_file = ? WHERE id = ?',
                            (symbol_name, new_id)
                        )

                audit(
                    'admin',
                    g.current_admin['username'],
                    'CANDIDATE_CREATED',
                    f'name={name}; symbol={symbol_code or "-"}; image={"yes" if symbol_name else "no"}'
                )
                database.commit()
                flash('Candidate created.', 'success')
                return redirect(url_for('candidates_list'))
            except sqlite3.IntegrityError:
                if new_id is not None:
                    images.delete_record_images('candidates', new_id, symbol_name)
                flash('Candidate name already exists.', 'error')

        return render_template(
            'candidate_form.html',
            candidate=None,
            form_action=url_for('candidate_new')
        )

    @app.route('/admin/candidates/<int:candidate_id>/edit', methods=['GET', 'POST'])
    @login_required
    def candidate_edit(candidate_id):
        election = get_election()
        if not can_edit_master_data(election):
            flash('Candidates cannot be modified after DRAFT state.', 'error')
            return redirect(url_for('candidates_list'))

        candidate = get_candidate_or_404(candidate_id)

        if request.method == 'POST':
            name = request.form.get('name', '').strip()
            symbol_code = request.form.get('symbol_code', '').strip() or None
            is_active = 1 if request.form.get('is_active') else 0
            symbol_file = candidate['symbol_file']

            if len(name) < 2 or len(name) > 120:
                flash('Candidate name must be 2 to 120 characters.', 'error')
                return render_template(
                    'candidate_form.html',
                    candidate=candidate,
                    form_action=url_for('candidate_edit', candidate_id=candidate_id)
                )

            if symbol_code and len(symbol_code) > 30:
                flash('Symbol code must be at most 30 characters.', 'error')
                return render_template(
                    'candidate_form.html',
                    candidate=candidate,
                    form_action=url_for('candidate_edit', candidate_id=candidate_id)
                )

            database = db.get_db()

            try:
                symbol_upload = request.files.get('symbol_image')
                if symbol_upload is not None and symbol_upload.filename:
                    symbol_name, symbol_error = images.save_candidate_symbol(symbol_upload, candidate_id)
                    if symbol_error:
                        flash(symbol_error, 'warning')
                    else:
                        symbol_file = symbol_name

                database.execute(
                    '''
                    UPDATE candidates
                    SET name = ?, symbol_code = ?, is_active = ?, symbol_file = ?
                    WHERE id = ?
                    ''',
                    (name, symbol_code, is_active, symbol_file, candidate_id)
                )
                audit(
                    'admin',
                    g.current_admin['username'],
                    'CANDIDATE_UPDATED',
                    f'id={candidate_id}; name={name}; symbol={symbol_code or "-"}'
                )
                database.commit()
                flash('Candidate updated.', 'success')
                return redirect(url_for('candidates_list'))
            except sqlite3.IntegrityError:
                flash('Candidate name already exists.', 'error')

        return render_template(
            'candidate_form.html',
            candidate=candidate,
            form_action=url_for('candidate_edit', candidate_id=candidate_id)
        )

    @app.route('/admin/candidates/<int:candidate_id>/delete', methods=['POST'])
    @login_required
    def candidate_delete(candidate_id):
        election = get_election()
        if not can_edit_master_data(election):
            flash('Candidates cannot be deleted after DRAFT state.', 'error')
            return redirect(url_for('candidates_list'))

        current_admin_password = request.form.get('current_admin_password', '')
        if not check_password_hash(g.current_admin['password_hash'], current_admin_password):
            flash('Security verification failed: Incorrect admin password.', 'error')
            return redirect(url_for('candidates_list'))

        candidate = get_candidate_or_404(candidate_id)
        database = db.get_db()

        vote_count = database.execute(
            'SELECT COUNT(*) AS c FROM votes WHERE candidate_id = ?',
            (candidate_id,)
        ).fetchone()['c']

        if vote_count > 0:
            flash('Candidate cannot be deleted because votes already exist for this candidate.', 'error')
            return redirect(url_for('candidates_list'))

        database.execute(
            'DELETE FROM candidates WHERE id = ?',
            (candidate_id,)
        )
        audit(
            'admin',
            g.current_admin['username'],
            'CANDIDATE_DELETED',
            f'id={candidate_id}; name={candidate["name"]}'
        )
        database.commit()

        images.delete_record_images('candidates', candidate_id, candidate['symbol_file'])

        flash('Candidate deleted.', 'success')
        return redirect(url_for('candidates_list'))

    @app.route('/admin/devices')
    @login_required
    def devices_list():
        devices = db.get_db().execute(
            'SELECT * FROM devices ORDER BY id DESC'
        ).fetchall()

        new_device_token = session.pop('new_device_token', None)

        return render_template(
            'devices.html',
            devices=devices,
            new_device_token=new_device_token
        )

    @app.route('/admin/devices/new', methods=['POST'])
    @login_required
    def device_new():
        name = request.form.get('name', '').strip()

        if len(name) < 2 or len(name) > 80:
            flash('Device name must be 2 to 80 characters.', 'error')
            return redirect(url_for('devices_list'))

        token = secrets.token_urlsafe(32)
        token_hash = hash_token(token)

        database = db.get_db()
        try:
            database.execute(
                '''
                INSERT INTO devices (name, token_hash, token_enc, is_active, created_at)
                VALUES (?, ?, ?, 1, ?)
                ''',
                (name, token_hash, crypto.enc_str(token), utcnow_str())
            )
            audit(
                'admin',
                g.current_admin['username'],
                'DEVICE_CREATED',
                f'name={name}'
            )
            database.commit()
            session['new_device_token'] = token
            flash('Device created. Copy the token now; it will not be shown again.', 'success')
        except sqlite3.IntegrityError:
            flash('Device name already exists.', 'error')

        return redirect(url_for('devices_list'))

    @app.route('/admin/devices/<int:device_id>/toggle', methods=['POST'])
    @login_required
    def device_toggle(device_id):
        device = get_device_or_404(device_id)
        database = db.get_db()

        new_state = 0 if device['is_active'] else 1
        database.execute(
            '''
            UPDATE devices
            SET is_active = ?
            WHERE id = ?
            ''',
            (new_state, device_id)
        )
        audit(
            'admin',
            g.current_admin['username'],
            'DEVICE_TOGGLED',
            f'id={device_id}; active={new_state}'
        )
        database.commit()

        flash('Device state updated.', 'success')
        return redirect(url_for('devices_list'))

    @app.route('/admin/devices/<int:device_id>/delete', methods=['POST'])
    @login_required
    def device_delete(device_id):
        device = get_device_or_404(device_id)
        database = db.get_db()
        database.execute('DELETE FROM devices WHERE id = ?', (device_id,))
        audit(
            'admin',
            g.current_admin['username'],
            'DEVICE_DELETED',
            f'id={device_id}; name={device["name"]}'
        )
        database.commit()
        flash(f'Device "{device["name"]}" deleted.', 'success')
        return redirect(url_for('devices_list'))

    @app.route('/admin/admins')
    @login_required
    def admins_list():
        admins = db.get_db().execute(
            'SELECT id, username, is_active, created_at FROM admin_users ORDER BY id ASC'
        ).fetchall()
        return render_template('admins.html', admins=admins)

    @app.route('/admin/admins/new', methods=['POST'])
    @login_required
    def admin_new():
        if not getattr(g, 'current_admin', None):
            flash('Authentication required.', 'error')
            return redirect(url_for('login'))

        current_admin_password = request.form.get('current_admin_password', '')
        if not check_password_hash(g.current_admin['password_hash'], current_admin_password):
            flash('Security verification failed: Incorrect current admin password.', 'error')
            return redirect(url_for('admins_list'))

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not username or len(username) < 3 or len(username) > 40:
            flash('Username must be between 3 and 40 characters.', 'error')
            return redirect(url_for('admins_list'))

        if len(password) < 6:
            flash('Password must be at least 6 characters.', 'error')
            return redirect(url_for('admins_list'))

        if password != confirm_password:
            flash('Passwords do not match.', 'error')
            return redirect(url_for('admins_list'))

        database = db.get_db()
        existing = database.execute(
            'SELECT id FROM admin_users WHERE username = ?', (username,)
        ).fetchone()
        if existing:
            flash(f'Admin username "{username}" already exists.', 'error')
            return redirect(url_for('admins_list'))

        try:
            database.execute(
                'INSERT INTO admin_users (username, password_hash, is_active, created_at) VALUES (?, ?, 1, ?)',
                (username, generate_password_hash(password), utcnow_str())
            )
            audit('admin', g.current_admin['username'], 'ADMIN_CREATED', f'username={username}')
            database.commit()
            flash(f'Admin user "{username}" created successfully.', 'success')
        except sqlite3.IntegrityError:
            database.rollback()
            flash(f'Admin username "{username}" already exists.', 'error')
        except Exception as e:
            database.rollback()
            flash(f'Failed to create admin user: {e}', 'error')

        return redirect(url_for('admins_list'))

    @app.route('/admin/admins/<int:admin_id>/toggle', methods=['POST'])
    @login_required
    def admin_toggle(admin_id):
        if not getattr(g, 'current_admin', None):
            flash('Authentication required.', 'error')
            return redirect(url_for('login'))

        database = db.get_db()
        target = database.execute('SELECT * FROM admin_users WHERE id = ?', (admin_id,)).fetchone()
        if not target:
            flash('Admin not found.', 'error')
            return redirect(url_for('admins_list'))

        if target['id'] == g.current_admin['id']:
            flash('You cannot deactivate your own logged-in admin account.', 'error')
            return redirect(url_for('admins_list'))

        new_state = 0 if target['is_active'] else 1
        if new_state == 0:
            active_count = database.execute(
                'SELECT COUNT(*) as cnt FROM admin_users WHERE is_active = 1'
            ).fetchone()['cnt']
            if active_count <= 1:
                flash('Cannot deactivate the only active admin account.', 'error')
                return redirect(url_for('admins_list'))

        try:
            database.execute('UPDATE admin_users SET is_active = ? WHERE id = ?', (new_state, admin_id))
            audit('admin', g.current_admin['username'], 'ADMIN_TOGGLED', f'target={target["username"]}; active={new_state}')
            database.commit()
            status_text = 'activated' if new_state else 'deactivated'
            flash(f'Admin "{target["username"]}" {status_text}.', 'success')
        except Exception as e:
            database.rollback()
            flash(f'Failed to update admin: {e}', 'error')

        return redirect(url_for('admins_list'))

    @app.route('/admin/admins/<int:admin_id>/delete', methods=['POST'])
    @login_required
    def admin_delete(admin_id):
        if not getattr(g, 'current_admin', None):
            flash('Authentication required.', 'error')
            return redirect(url_for('login'))

        current_admin_password = request.form.get('current_admin_password', '')
        if not check_password_hash(g.current_admin['password_hash'], current_admin_password):
            flash('Security verification failed: Incorrect admin password.', 'error')
            return redirect(url_for('admins_list'))

        database = db.get_db()
        target = database.execute('SELECT * FROM admin_users WHERE id = ?', (admin_id,)).fetchone()
        if not target:
            flash('Admin not found.', 'error')
            return redirect(url_for('admins_list'))

        if target['id'] == g.current_admin['id']:
            flash('You cannot delete your own logged-in admin account.', 'error')
            return redirect(url_for('admins_list'))

        active_count = database.execute(
            'SELECT COUNT(*) as cnt FROM admin_users WHERE is_active = 1'
        ).fetchone()['cnt']
        if target['is_active'] == 1 and active_count <= 1:
            flash('Cannot delete the only remaining active admin account.', 'error')
            return redirect(url_for('admins_list'))

        try:
            database.execute('UPDATE election SET published_by_admin_id = NULL WHERE published_by_admin_id = ?', (admin_id,))
            database.execute('DELETE FROM admin_users WHERE id = ?', (admin_id,))
            audit('admin', g.current_admin['username'], 'ADMIN_DELETED', f'target={target["username"]}')
            database.commit()
            flash(f'Admin user "{target["username"]}" deleted.', 'success')
        except Exception as e:
            database.rollback()
            flash(f'Failed to delete admin: {e}', 'error')

        return redirect(url_for('admins_list'))

    @app.route('/api/enrollment/active')
    def api_enrollment_active():
        device = get_device_from_request()
        if not device:
            return jsonify(status='error', message='Invalid or missing device token.'), 401

        election = get_election()
        if election is None or election['status'] != 'DRAFT':
            return jsonify(
                status='error',
                message='Enrollment is locked outside DRAFT state.'
            ), 400

        database = db.get_db()
        database.execute(
            'UPDATE devices SET last_seen_at = ? WHERE id = ?',
            (utcnow_str(), device['id'])
        )
        database.commit()

        enrollment = database.execute(
            '''
            SELECT fe.id, fe.voter_id, fe.expires_at
            FROM fingerprint_enrollments fe
            WHERE fe.status = 'PENDING'
              AND fe.expires_at > datetime('now')
            ORDER BY fe.id DESC
            LIMIT 1
            '''
        ).fetchone()

        if enrollment is None:
            return jsonify(status='ok', enrollment=None)

        token = make_enrollment_token(enrollment['id'], enrollment['voter_id'])

        return jsonify(
            status='ok',
            enrollment_id=enrollment['id'],
            voter_id=enrollment['voter_id'],
            expires_at=enrollment['expires_at'],
            enrollment_token=token
        )

    @app.route('/api/enrollment/complete', methods=['POST'])
    def api_enrollment_complete():
        device = get_device_from_request()
        if not device:
            return jsonify(status='error', message='Invalid or missing device token.'), 401

        election = get_election()
        if election is None or election['status'] != 'DRAFT':
            return jsonify(
                status='error',
                message='Enrollment is locked outside DRAFT state.'
            ), 400

        data = request.get_json(silent=True) or {}
        enrollment_token = data.get('enrollment_token')
        fingerprint_raw = data.get('fingerprint_id')

        if not enrollment_token or fingerprint_raw is None:
            return jsonify(
                status='error',
                message='enrollment_token and fingerprint_id are required.'
            ), 400

        try:
            fingerprint_id = int(fingerprint_raw)
        except (TypeError, ValueError):
            return jsonify(status='error', message='fingerprint_id must be an integer.'), 400

        if fingerprint_id < 0:
            return jsonify(status='error', message='fingerprint_id cannot be negative.'), 400

        try:
            payload = verify_enrollment_token(enrollment_token)
        except SignatureExpired:
            return jsonify(status='error', message='Enrollment token expired.'), 400
        except BadSignature:
            return jsonify(status='error', message='Invalid enrollment token.'), 400

        enrollment_id = payload.get('enrollment_id')
        voter_id = payload.get('voter_id')

        database = db.get_db()

        database.execute(
            'UPDATE devices SET last_seen_at = ? WHERE id = ?',
            (utcnow_str(), device['id'])
        )

        enrollment = database.execute(
            '''
            SELECT * FROM fingerprint_enrollments
            WHERE id = ? AND voter_id = ?
            ''',
            (enrollment_id, voter_id)
        ).fetchone()

        if enrollment is None:
            database.commit()
            return jsonify(status='error', message='Enrollment not found.'), 404

        if enrollment['status'] != 'PENDING':
            database.commit()
            return jsonify(status='error', message='Enrollment is not pending.'), 400

        if enrollment['expires_at'] <= utcnow_str():
            database.execute(
                '''
                UPDATE fingerprint_enrollments
                SET status = 'EXPIRED'
                WHERE id = ?
                ''',
                (enrollment_id,)
            )
            database.commit()
            return jsonify(status='error', message='Enrollment expired.'), 400

        voter = database.execute(
            'SELECT * FROM voters WHERE id = ?',
            (voter_id,)
        ).fetchone()

        if voter is None:
            database.commit()
            return jsonify(status='error', message='Voter not found.'), 404

        if voter['vote_state'] != 'NOT_VOTED':
            database.commit()
            return jsonify(status='error', message='Voter has already entered voting flow.'), 400

        existing = database.execute(
            'SELECT id FROM voters WHERE fingerprint_id = ? AND id != ?',
            (fingerprint_id, voter_id)
        ).fetchone()

        if existing:
            database.commit()
            return jsonify(
                status='error',
                message='This fingerprint ID is already assigned to another voter.'
            ), 409

        database.execute(
            '''
            UPDATE voters
            SET fingerprint_id = ?, updated_at = ?
            WHERE id = ?
            ''',
            (fingerprint_id, utcnow_str(), voter_id)
        )
        database.execute(
            '''
            UPDATE fingerprint_enrollments
            SET status = 'COMPLETED', completed_at = ?
            WHERE id = ?
            ''',
            (utcnow_str(), enrollment_id)
        )
        audit(
            'device',
            device['name'],
            'ENROLLMENT_COMPLETED',
            f'voter_id={voter_id}; fingerprint_id={fingerprint_id}'
        )
        database.commit()

        return jsonify(
            status='ok',
            voter_id=voter_id,
            fingerprint_id=fingerprint_id
        )

    @app.route('/api/ledger/checkpoint')
    def ledger_checkpoint():
        database = db.get_db()
        checkpoint = ledger.get_external_anchor_checkpoint(database)
        return jsonify(checkpoint)

    @app.route('/api/ed25519_public_key')
    def ed25519_public_key():
        pem = crypto.get_ed25519_public_key_pem()
        return pem, 200, {
            'Content-Type': 'application/x-pem-file',
            'Content-Disposition': 'inline; filename="ed25519_public.pem"'
        }

    @app.route('/api/ledger/final_seal')
    def ledger_final_seal():
        database = db.get_db()
        seal = ledger.get_final_election_seal(database)
        if not seal:
            return jsonify(status='error', message='Final seal not generated yet.'), 404
        return jsonify(seal)

    return app


app = create_app()

if __name__ == '__main__':
    base_dir = os.path.dirname(os.path.abspath(__file__))
    cert_path = os.environ.get('EVOTE_SSL_CERT', os.path.join(base_dir, 'cert.pem'))
    key_path = os.environ.get('EVOTE_SSL_KEY', os.path.join(base_dir, 'key.pem'))
    use_https_env = os.environ.get('USE_HTTPS', '').lower()
    use_https = use_https_env not in ('0', 'false', 'no')

    if use_https and (not os.path.exists(cert_path) or not os.path.exists(key_path)):
        try:
            import generate_ssl_cert
            generate_ssl_cert.generate_self_signed_cert(cert_path, key_path)
        except Exception:
            pass

    ssl_context = None
    if use_https and os.path.exists(cert_path) and os.path.exists(key_path):
        ssl_context = (cert_path, key_path)
        print(f"[HTTPS] TLS enabled: listening on https://0.0.0.0:5000 (Cert: {cert_path})")
    else:
        print("[HTTP] Listening on http://0.0.0.0:5000 (TLS disabled or cert missing)")

    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True, ssl_context=ssl_context)

