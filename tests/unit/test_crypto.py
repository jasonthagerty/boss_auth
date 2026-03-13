"""Unit tests for boss_auth crypto module."""

from __future__ import annotations

import pyotp

from boss_auth.crypto import (
    generate_api_key,
    generate_session_token,
    generate_totp_secret,
    hash_password,
    make_session_cookie,
    make_totp_pending_cookie,
    parse_session_cookie,
    split_api_key,
    verify_password,
    verify_token,
    verify_totp_code,
    verify_totp_pending_cookie,
)


def test_password_hash_verify():
    h = hash_password("mysecret")
    assert verify_password("mysecret", h)
    assert not verify_password("wrong", h)


def test_session_token_roundtrip():
    sid, token = generate_session_token()
    cookie = make_session_cookie(sid, token)
    parsed = parse_session_cookie(cookie)
    assert parsed == (sid, token)


def test_session_token_invalid():
    assert parse_session_cookie("notvalid") is None


def test_api_key_roundtrip():
    full_key, prefix, key_hash = generate_api_key()
    assert full_key.startswith("boss")
    assert "." in full_key
    parts = split_api_key(full_key)
    assert parts is not None
    _prefix, secret = parts
    assert verify_token(secret, key_hash)


def test_totp_pending_cookie():
    key = "testsecretkey1234"
    cookie = make_totp_pending_cookie("user123", key)
    result = verify_totp_pending_cookie(cookie, key)
    assert result == "user123"


def test_totp_pending_cookie_wrong_key():
    cookie = make_totp_pending_cookie("user123", "key1")
    assert verify_totp_pending_cookie(cookie, "key2") is None


def test_totp_secret_and_code():
    secret = generate_totp_secret()
    totp = pyotp.TOTP(secret)
    code = totp.now()
    assert verify_totp_code(secret, code)
    assert not verify_totp_code(secret, "000000")
