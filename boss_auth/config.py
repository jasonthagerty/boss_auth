"""AuthConfig -- configuration model for boss_auth."""

from __future__ import annotations

from pydantic import BaseModel


class AuthConfig(BaseModel):
    """Configuration for the auth system."""

    secret_key: str
    """Fernet key used to encrypt TOTP secrets. Must be URL-safe base64, 32 bytes."""

    db_url: str
    """SQLAlchemy async DB URL (same DB as host app is fine)."""

    cookie_name: str = "boss_session"
    """Name of the session cookie."""

    session_ttl_hours: int = 24
    """Session lifetime in hours."""

    totp_issuer: str = "Boss Suite"
    """Issuer name shown in authenticator apps."""

    app_name: str = "Boss Suite"
    """Display name used in templates."""

    static_prefix: str = "/static"
    """Prefix for static files (boss.css location)."""

    default_admin_password: str | None = None
    """If set and DB is empty, use this as the initial admin password.
    If None, a random password is generated and logged at WARNING."""

    max_failed_attempts: int = 5
    """Failed login attempts before lockout."""

    lockout_minutes: int = 15
    """Lockout duration in minutes."""

    min_password_length: int = 8
    """Minimum password length."""
