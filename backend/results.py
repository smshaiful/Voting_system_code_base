import json
import os
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from io import BytesIO


from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    g,
    send_file,
    current_app
)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

import db
import ledger
from voting_api import flush_shuffle_pool

results_bp = Blueprint('results_bp', __name__, url_prefix='/admin')


def utcnow_str():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if not getattr(g, 'current_admin', None):
            return redirect(url_for('login', next=request.path))
        return view(*args, **kwargs)
    return wrapped_view


def get_election(database):
    return database.execute(
        'SELECT * FROM election WHERE id = 1'
    ).fetchone()


def audit(actor_type, actor_name, action, details=''):
    ledger.append_audit(actor_type, actor_name, action, details)


@results_bp.before_app_request
def auto_close_expired_election():
    if request.endpoint == 'static':
        return

    try:
        database = db.get_db()
        election = database.execute(
            'SELECT status, end_at FROM election WHERE id = 1'
        ).fetchone()

        if election and election['status'] == 'ACTIVE' and election['end_at']:
            if utcnow_str() >= election['end_at']:
                # Flush pending RAM batch before closing
                flush_shuffle_pool(database, force=True)
                database.execute(
                    '''
                    UPDATE election
                    SET status = 'CLOSED',
                        end_at = ?,
                        updated_at = ?
                    WHERE id = 1
                      AND status = 'ACTIVE'
                    ''',
                    (election['end_at'], utcnow_str())
                )
                audit(
                    'system',
                    'auto-close',
                    'ELECTION_AUTO_CLOSED',
                    f'end_at={election["end_at"]}'
                )
                database.commit()

                # Generate cryptographic final election seal with Ed25519
                ledger.generate_final_election_seal(database)
                database.commit()
    except sqlite3.OperationalError:
        pass


def get_published_by_name(database, election):
    if not election['published_by_admin_id']:
        return None

    admin = database.execute(
        'SELECT username FROM admin_users WHERE id = ?',
        (election['published_by_admin_id'],)
    ).fetchone()

    if admin:
        return admin['username']

    return f'Admin #{election["published_by_admin_id"]}'


def calculate_results(database):
    # Flush any pending ballots from mix-net shuffle buffer
    flush_shuffle_pool(database, force=True)

    rows = database.execute(
        '''
        SELECT c.id,

               c.name,
               c.symbol_code,
               COUNT(v.id) AS vote_count
        FROM candidates c
        LEFT JOIN votes v ON v.candidate_id = c.id
        WHERE c.is_active = 1
        GROUP BY c.id
        ORDER BY vote_count DESC, c.name ASC
        '''
    ).fetchall()

    candidates = []

    for row in rows:
        candidates.append({
            'id': row['id'],
            'name': row['name'],
            'symbol_code': row['symbol_code'],
            'vote_count': row['vote_count']
        })

    previous_count = None
    current_rank = 0

    for index, candidate in enumerate(candidates):
        if candidate['vote_count'] != previous_count:
            current_rank = index + 1
            previous_count = candidate['vote_count']

        candidate['rank'] = current_rank

        tie = False
        if index > 0 and candidates[index - 1]['vote_count'] == candidate['vote_count']:
            tie = True
        if index + 1 < len(candidates) and candidates[index + 1]['vote_count'] == candidate['vote_count']:
            tie = True

        candidate['tie'] = tie

    total_votes = sum(candidate['vote_count'] for candidate in candidates)

    return {
        'candidates': candidates,
        'total_votes': total_votes
    }


def get_pdf_font():
    font_path = current_app.config.get('PDF_FONT_PATH')

    if font_path and os.path.exists(font_path):
        try:
            pdfmetrics.registerFont(TTFont('ResultFont', font_path))
            return 'ResultFont', True
        except Exception:
            pass

    return 'Helvetica', False


def safe_text(value, allow_unicode):
    text = '' if value is None else str(value)

    if allow_unicode:
        return text

    text = text.encode('ascii', 'ignore').decode('ascii').strip()
    return text or '-'


def build_result_pdf(election, results, published_by=None):
    font_name, unicode_ok = get_pdf_font()

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title='Election Result',
        author='Smart E-Voting System'
    )

    styles = getSampleStyleSheet()
    styles['Title'].fontName = font_name
    styles['Normal'].fontName = font_name

    cell_style = ParagraphStyle(
        'CellStyle',
        parent=styles['Normal'],
        fontName=font_name,
        fontSize=10,
        leading=12
    )

    elements = []

    elements.append(Paragraph('Official Election Result', styles['Title']))
    elements.append(Spacer(1, 12))

    elements.append(Paragraph(f"Election Title: {safe_text(election['title'], unicode_ok)}", styles['Normal']))

    election_date = election['end_at'] or election['start_at'] or 'Not available'
    elements.append(Paragraph(f"Election Date: {safe_text(election_date, unicode_ok)}", styles['Normal']))

    elements.append(Paragraph(f"Election Status: {safe_text(election['status'], unicode_ok)}", styles['Normal']))
    elements.append(Paragraph(f"Total Votes: {results['total_votes']}", styles['Normal']))

    if election['result_published_at']:
        publication_text = f"Publication Status: Published at {election['result_published_at']} UTC"
        if published_by:
            publication_text += f" by {safe_text(published_by, unicode_ok)}"
    else:
        publication_text = 'Publication Status: Unpublished draft'

    elements.append(Paragraph(publication_text, styles['Normal']))
    elements.append(Spacer(1, 18))

    table_data = [
        ['Rank', 'Candidate', 'Symbol', 'Votes']
    ]

    for candidate in results['candidates']:
        rank_text = str(candidate['rank'])
        if candidate['tie']:
            rank_text += ' (Tie)'

        table_data.append([
            rank_text,
            safe_text(candidate['name'], unicode_ok),
            safe_text(candidate['symbol_code'] or '-', unicode_ok),
            str(candidate['vote_count'])
        ])

    table = Table(table_data, colWidths=[70, 220, 110, 70])

    table.setStyle(TableStyle([
        ('FONTNAME', (0, 0), (-1, -1), font_name),
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))

    elements.append(table)
    elements.append(Spacer(1, 14))

    # Cryptographic Final Election Seal & QR Code
    seal_package = ledger.get_final_election_seal()
    if seal_package:
        seal_data = seal_package.get('seal_data', {})
        seal_sig = seal_package.get('signature', '')
        fp = seal_package.get('public_key_fingerprint', '')

        qr_text = json.dumps({
            'seal': 'FINAL_ELECTION_SEAL',
            'election_id': seal_data.get('election_id'),
            'total_votes': seal_data.get('total_votes'),
            'tail_hash': seal_data.get('final_ledger_tail_hash'),
            'sig': seal_sig,
            'closed_at': seal_data.get('closed_at')
        }, separators=(',', ':'))

        try:
            from reportlab.graphics.barcode import qr
            from reportlab.graphics.shapes import Drawing
            qr_widget = qr.QrCodeWidget(qr_text)
            bounds = qr_widget.getBounds()
            w = bounds[2] - bounds[0]
            h = bounds[3] - bounds[1]
            qr_size = 100
            drawing = Drawing(qr_size, qr_size, transform=[qr_size / w, 0, 0, qr_size / h, 0, 0])
            drawing.add(qr_widget)

            seal_info = [
                Paragraph('<b>Official Cryptographic Final Seal (Ed25519)</b>', styles['Normal']),
                Spacer(1, 4),
                Paragraph(f"<b>Seal Status:</b> Verified & Sealed at {safe_text(seal_data.get('closed_at'), unicode_ok)}", cell_style),
                Paragraph(f"<b>Ledger Tail Hash:</b> {seal_data.get('final_ledger_tail_hash', '')[:28]}...", cell_style),
                Paragraph(f"<b>Ed25519 Signature:</b> {seal_sig[:32]}...", cell_style),
                Paragraph(f"<b>Public Key Fingerprint:</b> {fp[:32]}...", cell_style),
                Paragraph("<font size='7' color='grey'>Scan QR code to independently verify this official election result using verify_ledger.py without access to server secrets.</font>", cell_style),
            ]

            seal_table = Table([[drawing, seal_info]], colWidths=[110, 360])
            seal_table.setStyle(TableStyle([
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
                ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e1')),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ('LEFTPADDING', (0, 0), (-1, -1), 6),
                ('RIGHTPADDING', (0, 0), (-1, -1), 6),
            ]))
            elements.append(seal_table)
            elements.append(Spacer(1, 14))
        except Exception:
            pass

    privacy_note = (
        'Privacy note: This report contains aggregate vote counts only. '
        'It does not contain voter names, roll numbers, phone numbers, or individual vote choices.'
    )
    elements.append(Paragraph(privacy_note, styles['Normal']))

    doc.build(elements)
    buffer.seek(0)

    return buffer


@results_bp.route('/results')
@login_required
def results_dashboard():
    database = db.get_db()
    election = get_election(database)

    if election is None:
        flash('Election row not found.', 'error')
        return redirect(url_for('admin_dashboard'))

    if election['status'] not in ('CLOSED', 'RESULT_GENERATED'):
        flash('Results are available only after the election is CLOSED.', 'warning')
        return redirect(url_for('admin_dashboard'))

    results = None
    if election['status'] == 'RESULT_GENERATED':
        results = calculate_results(database)

    published_by = get_published_by_name(database, election)

    final_seal = ledger.get_final_election_seal(database)
    final_seal_qr = None
    if final_seal:
        qr_text = json.dumps({
            'seal': 'FINAL_ELECTION_SEAL',
            'election_id': final_seal['seal_data'].get('election_id'),
            'total_votes': final_seal['seal_data'].get('total_votes'),
            'tail_hash': final_seal['seal_data'].get('final_ledger_tail_hash'),
            'sig': final_seal.get('signature'),
            'closed_at': final_seal['seal_data'].get('closed_at')
        }, separators=(',', ':'))
        try:
            final_seal_qr = ledger.generate_qr_base64(qr_text, size=180)
        except Exception:
            pass

    return render_template(
        'results.html',
        election=election,
        results=results,
        published_by=published_by,
        final_seal=final_seal,
        final_seal_qr=final_seal_qr
    )


@results_bp.route('/results/generate', methods=['POST'])
@login_required
def results_generate():
    database = db.get_db()
    election = get_election(database)

    if election['status'] not in ('CLOSED', 'RESULT_GENERATED'):
        flash('Results can be generated only after the election is CLOSED.', 'error')
        return redirect(url_for('admin_dashboard'))

    if election['status'] == 'CLOSED':
        # Flush pending RAM batch
        flush_shuffle_pool(database, force=True)

        database.execute(
            '''
            UPDATE election
            SET status = 'RESULT_GENERATED',
                updated_at = ?
            WHERE id = 1
            ''',
            (utcnow_str(),)
        )
        audit(
            'admin',
            g.current_admin['username'],
            'RESULTS_GENERATED',
            'Result generated from closed election'
        )
        # Ensure Final Election Seal is generated
        if not ledger.get_final_election_seal(database):
            ledger.generate_final_election_seal(database)

        flash('Results generated successfully and cryptographically sealed.', 'success')
    else:
        audit(
            'admin',
            g.current_admin['username'],
            'RESULTS_REFRESHED',
            'Result view recalculated'
        )
        flash('Results recalculated.', 'success')

    database.commit()
    return redirect(url_for('results_bp.results_dashboard'))


@results_bp.route('/results/publish', methods=['POST'])
@login_required
def results_publish():
    database = db.get_db()
    election = get_election(database)

    if election['status'] != 'RESULT_GENERATED':
        flash('Generate results before publishing.', 'error')
        return redirect(url_for('results_bp.results_dashboard'))

    if election['result_published_at']:
        flash('Result is already published.', 'warning')
        return redirect(url_for('results_bp.results_dashboard'))

    now = utcnow_str()

    database.execute(
        '''
        UPDATE election
        SET result_published_at = ?,
            published_by_admin_id = ?,
            updated_at = ?
        WHERE id = 1
        ''',
        (now, g.current_admin['id'], now)
    )

    audit(
        'admin',
        g.current_admin['username'],
        'RESULT_PUBLISHED',
        f'published_at={now}'
    )

    database.commit()
    flash('Result published manually by admin.', 'success')
    return redirect(url_for('results_bp.results_dashboard'))


@results_bp.route('/results/pdf')
@login_required
def results_pdf():
    database = db.get_db()
    election = get_election(database)

    if election['status'] != 'RESULT_GENERATED':
        flash('Generate results before downloading the PDF.', 'error')
        return redirect(url_for('results_bp.results_dashboard'))

    results = calculate_results(database)
    published_by = get_published_by_name(database, election)

    pdf_buffer = build_result_pdf(election, results, published_by)

    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=False,
        download_name='election-result.pdf'
    )


@results_bp.route('/election/auto-close', methods=['GET', 'POST'])
@login_required
def auto_close_form():
    database = db.get_db()
    election = get_election(database)

    if request.method == 'POST':
        if election['status'] != 'DRAFT':
            flash('Auto close time can be edited only in DRAFT state.', 'error')
            return redirect(url_for('results_bp.auto_close_form'))

        end_raw = request.form.get('end_at', '').strip()
        end_str = None

        if end_raw:
            parsed = None

            for fmt in ('%Y-%m-%dT%H:%M', '%Y-%m-%dT%H:%M:%S'):
                try:
                    parsed = datetime.strptime(end_raw, fmt)
                    break
                except ValueError:
                    continue

            if parsed is None:
                flash('Invalid datetime format.', 'error')
                return redirect(url_for('results_bp.auto_close_form'))

            end_str = parsed.strftime('%Y-%m-%d %H:%M:%S')

        database.execute(
            '''
            UPDATE election
            SET end_at = ?,
                updated_at = ?
            WHERE id = 1
            ''',
            (end_str, utcnow_str())
        )

        audit(
            'admin',
            g.current_admin['username'],
            'AUTO_CLOSE_CONFIGURED',
            f'end_at={end_str or "cleared"}'
        )

        database.commit()
        flash('Auto close configuration saved.', 'success')
        return redirect(url_for('results_bp.auto_close_form'))

    end_at_input = ''
    if election['end_at']:
        end_at_input = election['end_at'][:16].replace(' ', 'T')

    return render_template(
        'auto_close_form.html',
        election=election,
        end_at_input=end_at_input,
        now_utc=utcnow_str()
    )


def register_results(app):
    app.config.setdefault(
        'PDF_FONT_PATH',
        os.environ.get('EVOTE_PDF_BENGALI_FONT', '')
    )
    app.register_blueprint(results_bp)
@results_bp.route('/election/new', methods=['POST'])
@login_required
def election_new():
    database = db.get_db()
    election = get_election(database)

    if election is None:
        flash('Election row not found.', 'error')
        return redirect(url_for('admin_dashboard'))

    if election['status'] not in ('CLOSED', 'RESULT_GENERATED'):
        flash('New election can be started only after the previous election is CLOSED or RESULT_GENERATED.', 'error')
        return redirect(url_for('admin_dashboard'))

    results = calculate_results(database)

    summary_parts = [
        f"{c['name']}={c['vote_count']}" for c in results['candidates']
    ]
    summary = '; '.join(summary_parts) if summary_parts else 'no candidates'

    # Preserve election history in election_archives before clearing current votes
    database.execute(
        '''
        INSERT INTO election_archives (
            election_title, start_at, end_at, total_votes,
            result_summary, results_json, archived_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''',
        (
            election['title'],
            election['start_at'],
            election['end_at'] or utcnow_str(),
            results['total_votes'],
            summary,
            json.dumps(results),
            g.current_admin['username'],
            utcnow_str()
        )
    )

    database.execute('DELETE FROM votes')
    database.execute('DELETE FROM vote_shuffle_pool')
    database.execute('DELETE FROM election_voters WHERE election_id = ?', (election['id'],))

    database.execute(
        '''
        UPDATE voters
        SET vote_state = 'NOT_VOTED',
            ballot_token_hash = NULL,
            ballot_opened_at = NULL,
            ballot_confirmed_at = NULL,
            updated_at = ?
        ''',
        (utcnow_str(),)
    )


    database.execute(
        "UPDATE fingerprint_enrollments SET status = 'CANCELLED' WHERE status = 'PENDING'"
    )

    database.execute(
        '''
        UPDATE election
        SET status = 'DRAFT',
            start_at = NULL,
            end_at = NULL,
            result_published_at = NULL,
            published_by_admin_id = NULL,
            updated_at = ?
        WHERE id = 1
        ''',
        (utcnow_str(),)
    )

    audit(
        'admin',
        g.current_admin['username'],
        'NEW_ELECTION_STARTED',
        f"previous_status={election['status']}; total_votes={results['total_votes']}; result_summary={summary}"
    )

    database.commit()

    flash('Previous election preserved in archives and audit ledger. New DRAFT election is ready.', 'success')
    return redirect(url_for('admin_dashboard'))


@results_bp.route('/archives')
@login_required
def archives_list():
    database = db.get_db()
    archives = database.execute(
        'SELECT * FROM election_archives ORDER BY id DESC'
    ).fetchall()
    return render_template('archives.html', archives=archives)


@results_bp.route('/archives/<int:archive_id>')
@login_required
def archive_detail(archive_id):
    database = db.get_db()
    archive = database.execute(
        'SELECT * FROM election_archives WHERE id = ?',
        (archive_id,)
    ).fetchone()

    if not archive:
        flash('Archived election record not found.', 'error')
        return redirect(url_for('results_bp.archives_list'))

    results = {}
    if archive['results_json']:
        try:
            results = json.loads(archive['results_json'])
        except Exception:
            results = {}

    candidates = results.get('candidates', [])
    total_votes = results.get('total_votes', archive['total_votes'])

    winner = None
    is_tie = False
    if candidates:
        top_candidates = [c for c in candidates if c.get('rank') == 1]
        if len(top_candidates) == 1 and top_candidates[0].get('vote_count', 0) > 0:
            winner = top_candidates[0]
        elif len(top_candidates) > 1 and top_candidates[0].get('vote_count', 0) > 0:
            is_tie = True

    return render_template(
        'archive_detail.html',
        archive=archive,
        results=results,
        candidates=candidates,
        total_votes=total_votes,
        winner=winner,
        is_tie=is_tie
    )


@results_bp.route('/archives/<int:archive_id>/pdf')
@login_required
def archive_pdf(archive_id):
    database = db.get_db()
    archive = database.execute(
        'SELECT * FROM election_archives WHERE id = ?',
        (archive_id,)
    ).fetchone()

    if not archive:
        flash('Archived election record not found.', 'error')
        return redirect(url_for('results_bp.archives_list'))

    if not archive['results_json']:
        flash('No detailed results data found for this archive.', 'error')
        return redirect(url_for('results_bp.archive_detail', archive_id=archive_id))

    try:
        results = json.loads(archive['results_json'])
    except Exception:
        flash('Failed to parse archived results JSON.', 'error')
        return redirect(url_for('results_bp.archive_detail', archive_id=archive_id))

    election_mock = {
        'title': archive['election_title'],
        'start_at': archive['start_at'],
        'end_at': archive['end_at'],
        'status': 'ARCHIVED',
        'result_published_at': archive['created_at'],
    }

    pdf_buffer = build_result_pdf(election_mock, results, archive['archived_by'])

    filename = f"election-archive-{archive_id}-result.pdf"
    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=filename
    )


ADMIN_ACTION_CATEGORIES = {
    'VOTER_CREATED': ('Voter', 'Added'),
    'VOTER_DELETED': ('Voter', 'Deleted'),
    'VOTER_UPDATED': ('Voter', 'Updated'),
    'ELECTION_VOTERS_IMPORTED_ALL': ('Voter', 'Imported All'),
    'ELECTION_VOTERS_CLEARED_ALL': ('Voter', 'Cleared Roll'),
    'ELECTION_VOTER_ASSIGNED': ('Voter', 'Added to Roll'),
    'ELECTION_VOTER_REMOVED': ('Voter', 'Removed from Roll'),
    'CANDIDATE_CREATED': ('Candidate', 'Added'),
    'CANDIDATE_DELETED': ('Candidate', 'Deleted'),
    'CANDIDATE_UPDATED': ('Candidate', 'Updated'),
    'ADMIN_CREATED': ('Admin', 'Added'),
    'ADMIN_DELETED': ('Admin', 'Deleted'),
    'ADMIN_TOGGLED': ('Admin', 'Toggled'),
    'PASSWORD_RESET': ('Admin', 'Password Reset'),
    'DEVICE_CREATED': ('Device', 'Added'),
    'DEVICE_DELETED': ('Device', 'Deleted'),
    'DEVICE_TOGGLED': ('Device', 'Toggled'),
}


def build_admin_actions_pdf(records, category_filter='all'):
    font_name, unicode_ok = get_pdf_font()

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=30,
        rightMargin=30,
        topMargin=30,
        bottomMargin=30,
        title='Administrative Custody & Action Audit Report',
        author='Smart E-Voting System'
    )

    styles = getSampleStyleSheet()
    styles['Title'].fontName = font_name
    styles['Normal'].fontName = font_name

    cell_style = ParagraphStyle(
        'AuditCellStyle',
        parent=styles['Normal'],
        fontName=font_name,
        fontSize=8,
        leading=10
    )

    header_cell_style = ParagraphStyle(
        'AuditHeaderStyle',
        parent=styles['Normal'],
        fontName=font_name,
        fontSize=9,
        leading=11,
        textColor=colors.white
    )

    elements = []

    elements.append(Paragraph('Administrative Activity & Custody Audit Report', styles['Title']))
    elements.append(Spacer(1, 8))

    elements.append(Paragraph(
        f"Scope / Category: <b>{safe_text(category_filter.upper(), unicode_ok)}</b> &nbsp;|&nbsp; "
        f"Total Logged Actions: <b>{len(records)}</b> &nbsp;|&nbsp; "
        f"Report Generated: <b>{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}</b>",
        styles['Normal']
    ))
    elements.append(Spacer(1, 14))

    table_data = [
        [
            Paragraph('<b>Time (UTC)</b>', header_cell_style),
            Paragraph('<b>Admin</b>', header_cell_style),
            Paragraph('<b>Category</b>', header_cell_style),
            Paragraph('<b>Action</b>', header_cell_style),
            Paragraph('<b>Target & Details</b>', header_cell_style)
        ]
    ]

    for r in records:
        table_data.append([
            Paragraph(safe_text(r['created_at'], unicode_ok), cell_style),
            Paragraph(safe_text(r['actor_name'], unicode_ok), cell_style),
            Paragraph(safe_text(r['category'], unicode_ok), cell_style),
            Paragraph(safe_text(r['action_label'], unicode_ok), cell_style),
            Paragraph(safe_text(r['details'] or '-', unicode_ok), cell_style),
        ])

    table = Table(table_data, colWidths=[105, 75, 70, 75, 210])
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0f172a')),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#f8fafc'), colors.white]),
        ('TOPPADDING', (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
    ]))

    elements.append(table)
    elements.append(Spacer(1, 16))

    seal_note = (
        'Cryptographic Guarantee: Every event in this audit trail is mathematically chained '
        'using HMAC-SHA256 keyed hashing. Any unauthorized modification or deletion in the '
        'underlying database will immediately break ledger integrity verification.'
    )
    elements.append(Paragraph(seal_note, styles['Normal']))

    doc.build(elements)
    buffer.seek(0)
    return buffer


def get_filtered_audit_records(category='all'):
    database = db.get_db()
    all_actions = list(ADMIN_ACTION_CATEGORIES.keys())

    placeholders = ', '.join('?' for _ in all_actions)
    rows = database.execute(
        f'''
        SELECT id, created_at, actor_type, actor_name, action, details, prev_hash, hash
        FROM audit_log
        WHERE action IN ({placeholders})
        ORDER BY id DESC
        ''',
        all_actions
    ).fetchall()

    processed = []
    for r in rows:
        action = r['action']
        cat, action_lbl = ADMIN_ACTION_CATEGORIES.get(action, ('Other', action))

        if category == 'voters' and cat != 'Voter':
            continue
        elif category == 'candidates' and cat != 'Candidate':
            continue
        elif category == 'admins' and cat != 'Admin':
            continue
        elif category == 'devices' and cat != 'Device':
            continue

        item = dict(r)
        item['category'] = cat
        item['action_label'] = action_lbl
        processed.append(item)

    return processed


@results_bp.route('/archives/admin-actions')
@login_required
def archives_admin_actions():
    category = request.args.get('category', 'all').lower()
    if category not in ('all', 'voters', 'candidates', 'admins', 'devices'):
        category = 'all'

    records = get_filtered_audit_records(category)

    counts = {
        'all': len(get_filtered_audit_records('all')),
        'voters': len(get_filtered_audit_records('voters')),
        'candidates': len(get_filtered_audit_records('candidates')),
        'admins': len(get_filtered_audit_records('admins')),
        'devices': len(get_filtered_audit_records('devices')),
    }

    return render_template(
        'admin_actions_archive.html',
        records=records,
        current_category=category,
        counts=counts
    )


@results_bp.route('/archives/admin-actions/pdf')
@login_required
def archives_admin_actions_pdf():
    category = request.args.get('category', 'all').lower()
    if category not in ('all', 'voters', 'candidates', 'admins', 'devices'):
        category = 'all'

    records = get_filtered_audit_records(category)

    pdf_buffer = build_admin_actions_pdf(records, category)

    filename = f"admin-actions-audit-{category}.pdf"
    return send_file(
        pdf_buffer,
        mimetype='application/pdf',
        as_attachment=True,
        download_name=filename
    )

