"""Cryptographic utilities for boss_auth."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet

_ph = PasswordHasher()

# ---------------------------------------------------------------------------
# Password / session token hashing
# ---------------------------------------------------------------------------


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, password)
    except VerifyMismatchError:
        return False


def hash_token(token: str) -> str:
    """Hash a session token or API key with argon2."""
    return _ph.hash(token)


def verify_token(token: str, hashed: str) -> bool:
    try:
        return _ph.verify(hashed, token)
    except VerifyMismatchError:
        return False


# ---------------------------------------------------------------------------
# Session cookies
# ---------------------------------------------------------------------------


def generate_session_token() -> tuple[str, str]:
    """Return (session_id, raw_token). Cookie = '{id}:{token}'."""
    session_id = secrets.token_urlsafe(16)
    raw_token = secrets.token_hex(32)
    return session_id, raw_token


def make_session_cookie(session_id: str, raw_token: str) -> str:
    return f"{session_id}:{raw_token}"


def parse_session_cookie(cookie: str) -> tuple[str, str] | None:
    parts = cookie.split(":", 1)
    if len(parts) != 2:
        return None
    return parts[0], parts[1]


# ---------------------------------------------------------------------------
# API keys
# ---------------------------------------------------------------------------


def generate_api_key() -> tuple[str, str, str]:
    """Return (full_key, key_prefix, key_hash). full_key shown once to user."""
    prefix = secrets.token_hex(4)  # 8 hex chars
    secret = secrets.token_hex(32)  # 64 hex chars
    full_key = f"boss{prefix}.{secret}"
    key_hash = hash_token(secret)
    return full_key, f"boss{prefix}", key_hash


def split_api_key(full_key: str) -> tuple[str, str] | None:
    """Split 'boss<prefix>.<secret>' -> (prefix_with_boss, secret)."""
    if "." not in full_key:
        return None
    prefix_part, secret_part = full_key.split(".", 1)
    return prefix_part, secret_part


# ---------------------------------------------------------------------------
# Pending 2FA HMAC cookie
# ---------------------------------------------------------------------------


def make_totp_pending_cookie(user_id: str, signing_key: str) -> str:
    """Create HMAC-signed pending TOTP cookie with 5-min TTL."""
    expires = int(time.time()) + 300
    payload = f"{user_id}:{expires}"
    sig = hmac.new(signing_key.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_totp_pending_cookie(cookie: str, signing_key: str) -> str | None:
    """Verify HMAC-signed cookie; return user_id or None."""
    parts = cookie.rsplit(":", 1)
    if len(parts) != 2:
        return None
    payload, sig = parts
    expected = hmac.new(signing_key.encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    uid_expires = payload.rsplit(":", 1)
    if len(uid_expires) != 2:
        return None
    user_id, expires_str = uid_expires
    try:
        if int(time.time()) > int(expires_str):
            return None
    except ValueError:
        return None
    return user_id


# ---------------------------------------------------------------------------
# TOTP
# ---------------------------------------------------------------------------


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str, issuer: str) -> str:
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=username, issuer_name=issuer)


def verify_totp_code(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)


def generate_backup_codes(count: int = 8) -> list[str]:
    """Generate plaintext backup codes."""
    return [secrets.token_urlsafe(8)[:10].upper() for _ in range(count)]


# ---------------------------------------------------------------------------
# Fernet TOTP secret encryption
# ---------------------------------------------------------------------------


def encrypt_totp_secret(secret: str, fernet_key: str) -> str:
    f = Fernet(fernet_key.encode())
    return f.encrypt(secret.encode()).decode()


def decrypt_totp_secret(encrypted: str, fernet_key: str) -> str:
    f = Fernet(fernet_key.encode())
    return f.decrypt(encrypted.encode()).decode()
