import hashlib
import hmac
import os
from functools import lru_cache

import hashlib
import hmac
import os
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

PREFIX = 'enc:'


def _get_instance_dir(custom_dir=None):
    if custom_dir:
        return custom_dir
    try:
        from flask import current_app
        if current_app and current_app.instance_path:
            return current_app.instance_path
    except Exception:
        pass
    env_dir = os.environ.get('EVOTE_INSTANCE_DIR')
    if env_dir:
        return env_dir
    base_dir = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base_dir, 'instance')


def get_ed25519_key_paths(instance_dir=None):
    inst = _get_instance_dir(instance_dir)
    os.makedirs(inst, exist_ok=True)
    priv_path = os.environ.get('EVOTE_ED25519_PRIVKEY', os.path.join(inst, 'ed25519_private.pem'))
    pub_path = os.environ.get('EVOTE_ED25519_PUBKEY', os.path.join(inst, 'ed25519_public.pem'))
    return priv_path, pub_path


def get_ed25519_private_key(instance_dir=None):
    priv_path, pub_path = get_ed25519_key_paths(instance_dir)
    if os.path.exists(priv_path):
        try:
            with open(priv_path, 'rb') as f:
                return serialization.load_pem_private_key(f.read(), password=None)
        except Exception:
            pass

    # Generate new Ed25519 keypair
    private_key = ed25519.Ed25519PrivateKey.generate()
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open(priv_path, 'wb') as f:
        f.write(priv_bytes)

    public_key = private_key.public_key()
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(pub_path, 'wb') as f:
        f.write(pub_bytes)

    return private_key


def get_ed25519_public_key(instance_dir=None):
    priv_path, pub_path = get_ed25519_key_paths(instance_dir)
    if os.path.exists(pub_path):
        try:
            with open(pub_path, 'rb') as f:
                return serialization.load_pem_public_key(f.read())
        except Exception:
            pass
    # If public key file doesn't exist, ensure private key generates it
    priv = get_ed25519_private_key(instance_dir)
    return priv.public_key()


def get_ed25519_public_key_pem(instance_dir=None):
    pub = get_ed25519_public_key(instance_dir)
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')


def get_ed25519_public_key_fingerprint(instance_dir=None):
    pub = get_ed25519_public_key(instance_dir)
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    return hashlib.sha256(pub_raw).hexdigest()


def sign_ed25519(data, instance_dir=None):
    """
    Signs data using the server's Ed25519 Private Key.
    Returns 128-character hex-encoded digital signature string.
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    priv = get_ed25519_private_key(instance_dir)
    sig_bytes = priv.sign(data)
    return sig_bytes.hex()


def verify_ed25519(data, signature_hex, public_key=None, public_key_path=None, instance_dir=None):
    """
    Verifies an Ed25519 digital signature against the Public Key.
    Returns True if valid, False otherwise.
    """
    if not signature_hex or not data:
        return False
    if isinstance(data, str):
        data = data.encode('utf-8')
    try:
        sig_bytes = bytes.fromhex(signature_hex)
        if len(sig_bytes) != 64:
            return False

        if public_key is None:
            if public_key_path and os.path.exists(public_key_path):
                with open(public_key_path, 'rb') as f:
                    public_key = serialization.load_pem_public_key(f.read())
            else:
                public_key = get_ed25519_public_key(instance_dir)

        public_key.verify(sig_bytes, data)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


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

