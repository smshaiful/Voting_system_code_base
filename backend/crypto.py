import hashlib
import hmac
import os
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

PREFIX = 'enc:'


def get_secret_key():
    key = os.environ.get('EVOTE_DATA_KEY', '').strip()
    if not key:
        key = os.environ.get('EVOTE_SECRET_KEY', '').strip()
    if not key:
        key = 'evote-local-university-pepper-2026'
    return key


@lru_cache(maxsize=1)
def _fernet():
    key = os.environ.get('EVOTE_DATA_KEY', '').strip()
    if not key:
        return None
    try:
        return Fernet(key.encode('utf-8'))
    except Exception:
        return None


def encryption_enabled():
    return _fernet() is not None


def enc_str(value):
    if value is None:
        return None
    text = str(value)
    if text.startswith(PREFIX):
        return text
    f = _fernet()
    if f is None:
        return text
    return PREFIX + f.encrypt(text.encode('utf-8')).decode('utf-8')


def dec_str(value):
    if value is None:
        return None
    text = str(value)
    if not text.startswith(PREFIX):
        return text
    f = _fernet()
    if f is None:
        return '[encrypted - key missing]'
    try:
        return f.decrypt(text[len(PREFIX):].encode('utf-8')).decode('utf-8')
    except InvalidToken:
        return '[encrypted - cannot decrypt]'


def blind_index(value):
    """
    Computes a cryptographic HMAC-SHA256 blind index for deterministic search
    over encrypted fields (e.g. roll numbers) without leaking the plaintext.
    Prevents dictionary and rainbow-table attacks by salting/keying with the system secret.
    """
    if value is None:
        return None
    key = get_secret_key().encode('utf-8')
    normalized = str(value).strip().lower().encode('utf-8')
    return hmac.new(key, normalized, hashlib.sha256).hexdigest()

