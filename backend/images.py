import os
import hashlib
from functools import wraps

from flask import Blueprint, g, request, send_file, url_for, redirect, abort
from PIL import Image
from werkzeug.utils import secure_filename

import db


images_bp = Blueprint('images_bp', __name__)

ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg'}
SYMBOL_SIZE = 40


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if not getattr(g, 'current_admin', None):
            return redirect(url_for('login', next=request.path))
        return view(*args, **kwargs)
    return wrapped_view


def get_device_from_request():
    token = request.headers.get('X-Device-Token')
    if not token:
        return None

    token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
    database = db.get_db()
    return database.execute(
        'SELECT * FROM devices WHERE token_hash = ? AND is_active = 1',
        (token_hash,)
    ).fetchone()


def upload_root():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')


def record_dir(kind, record_id):
    path = os.path.join(upload_root(), kind)
    os.makedirs(path, exist_ok=True)
    return path


def allowed_file(name):
    return '.' in name and name.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def fit_square(img, size):
    img = img.convert('RGB')
    canvas = Image.new('RGB', (size, size), (255, 255, 255))
    img.thumbnail((size, size))
    x = (size - img.width) // 2
    y = (size - img.height) // 2
    canvas.paste(img, (x, y))
    return canvas


def to_rgb565(img):
    pixels = img.load()
    out = bytearray()
    for y in range(img.height):
        for x in range(img.width):
            r, gr, b = pixels[x, y]
            c = ((r & 0xF8) << 8) | ((gr & 0xFC) << 3) | (b >> 3)
            out += c.to_bytes(2, 'little')
    return bytes(out)


def delete_record_images(kind, record_id, filename):
    directory = record_dir(kind, record_id)

    if filename:
        path = os.path.join(directory, filename)
        if os.path.exists(path):
            os.remove(path)

    prefix = 'voter_' if kind == 'voters' else 'candidate_'
    rgb_path = os.path.join(directory, f'{prefix}{record_id}.rgb565')
    if os.path.exists(rgb_path):
        os.remove(rgb_path)


def save_voter_photo(file_storage, voter_id):
    if not file_storage or not file_storage.filename:
        return None, 'No file selected.'

    if not allowed_file(file_storage.filename):
        return None, 'Only PNG or JPG images are allowed.'

    directory = record_dir('voters', voter_id)

    for old in os.listdir(directory):
        if old.startswith(f'voter_{voter_id}.'):
            os.remove(os.path.join(directory, old))

    ext = file_storage.filename.rsplit('.', 1)[1].lower()
    name = f'voter_{voter_id}.{ext}'
    path = os.path.join(directory, name)
    file_storage.save(path)

    if os.path.getsize(path) > 2 * 1024 * 1024:
        os.remove(path)
        return None, 'Image too large (max 2 MB).'

    try:
        with Image.open(path) as im:
            im.verify()
    except Exception:
        os.remove(path)
        return None, 'File is not a valid image.'

    return name, None


def save_candidate_symbol(file_storage, candidate_id):
    if not file_storage or not file_storage.filename:
        return None, 'No file selected.'

    if not allowed_file(file_storage.filename):
        return None, 'Only PNG or JPG images are allowed.'

    directory = record_dir('candidates', candidate_id)

    for old in os.listdir(directory):
        if old.startswith(f'candidate_{candidate_id}.'):
            os.remove(os.path.join(directory, old))

    ext = file_storage.filename.rsplit('.', 1)[1].lower()
    name = f'candidate_{candidate_id}.{ext}'
    path = os.path.join(directory, name)
    file_storage.save(path)

    if os.path.getsize(path) > 2 * 1024 * 1024:
        os.remove(path)
        return None, 'Image too large (max 2 MB).'

    try:
        with Image.open(path) as im:
            square = fit_square(im, SYMBOL_SIZE)
        rgb = to_rgb565(square)
        with open(os.path.join(directory, f'candidate_{candidate_id}.rgb565'), 'wb') as f:
            f.write(rgb)
    except Exception:
        delete_record_images('candidates', candidate_id, name)
        return None, 'File is not a valid image.'

    return name, None


@images_bp.route('/admin/voters/<int:voter_id>/photo')
@login_required
def voter_photo(voter_id):
    database = db.get_db()
    voter = database.execute(
        'SELECT photo_file FROM voters WHERE id = ?',
        (voter_id,)
    ).fetchone()

    if voter is None or not voter['photo_file']:
        abort(404)

    return send_file(
        os.path.join(record_dir('voters', voter_id), voter['photo_file'])
    )


@images_bp.route('/admin/candidates/<int:candidate_id>/symbol')
@login_required
def candidate_symbol(candidate_id):
    database = db.get_db()
    candidate = database.execute(
        'SELECT symbol_file FROM candidates WHERE id = ?',
        (candidate_id,)
    ).fetchone()

    if candidate is None or not candidate['symbol_file']:
        abort(404)

    return send_file(
        os.path.join(record_dir('candidates', candidate_id), candidate['symbol_file'])
    )


@images_bp.route('/api/candidates/<int:candidate_id>/symbol.rgb565')
def candidate_symbol_rgb565(candidate_id):
    device = get_device_from_request()
    if not device:
        return {'status': 'error', 'message': 'Invalid or missing device token.'}, 401

    path = os.path.join(
        record_dir('candidates', candidate_id),
        f'candidate_{candidate_id}.rgb565'
    )

    if not os.path.exists(path):
        return {'status': 'error', 'message': 'Symbol image not found.'}, 404

    return send_file(path, mimetype='application/octet-stream')


def register_images(app):
    app.config.setdefault('MAX_CONTENT_LENGTH', 3 * 1024 * 1024)
    os.makedirs(upload_root(), exist_ok=True)
    app.register_blueprint(images_bp)
