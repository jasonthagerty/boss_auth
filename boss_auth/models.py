"""SQLAlchemy ORM models for boss_auth (auth_* prefix)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _now() -> datetime:
    return datetime.now(UTC)


def _uuid() -> str:
    return str(uuid.uuid4())


class AuthBase(DeclarativeBase):
    pass


class UserDB(AuthBase):
    __tablename__ = "auth_users"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_login: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    roles: Mapped[list[UserRoleDB]] = relationship(
        "UserRoleDB", back_populates="user", cascade="all, delete-orphan"
    )
    sessions: Mapped[list[SessionDB]] = relationship(
        "SessionDB", back_populates="user", cascade="all, delete-orphan"
    )
    api_keys: Mapped[list[ApiKeyDB]] = relationship(
        "ApiKeyDB", back_populates="user", cascade="all, delete-orphan"
    )
    totp_config: Mapped[TotpConfigDB | None] = relationship(
        "TotpConfigDB", back_populates="user", cascade="all, delete-orphan", uselist=False
    )
    totp_backup_codes: Mapped[list[TotpBackupCodeDB]] = relationship(
        "TotpBackupCodeDB", back_populates="user", cascade="all, delete-orphan"
    )


class RoleDB(AuthBase):
    __tablename__ = "auth_roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)

    user_roles: Mapped[list[UserRoleDB]] = relationship("UserRoleDB", back_populates="role")


class UserRoleDB(AuthBase):
    __tablename__ = "auth_user_roles"
    __table_args__ = (UniqueConstraint("user_id", "role_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(
        String, ForeignKey("auth_users.id", ondelete="CASCADE"), nullable=False
    )
    role_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("auth_roles.id", ondelete="CASCADE"), nullable=False
    )

    user: Mapped[UserDB] = relationship("UserDB", back_populates="roles")
    role: Mapped[RoleDB] = relationship("RoleDB", back_populates="user_roles")


class SessionDB(AuthBase):
    __tablename__ = "auth_sessions"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        String, ForeignKey("auth_users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    ip: Mapped[str | None] = mapped_column(String, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String, nullable=True)

    user: Mapped[UserDB] = relationship("UserDB", back_populates="sessions")


class ApiKeyDB(AuthBase):
    __tablename__ = "auth_api_keys"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        String, ForeignKey("auth_users.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String, nullable=False)
    key_hash: Mapped[str] = mapped_column(String, nullable=False)
    key_prefix: Mapped[str] = mapped_column(String, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    user: Mapped[UserDB] = relationship("UserDB", back_populates="api_keys")


class TotpConfigDB(AuthBase):
    __tablename__ = "auth_totp_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(
        String, ForeignKey("auth_users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    secret_enc: Mapped[str] = mapped_column(String, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    enrolled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[UserDB] = relationship("UserDB", back_populates="totp_config")


class TotpBackupCodeDB(AuthBase):
    __tablename__ = "auth_totp_backup_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[str] = mapped_column(
        String, ForeignKey("auth_users.id", ondelete="CASCADE"), nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[UserDB] = relationship("UserDB", back_populates="totp_backup_codes")


async def create_auth_tables(db_url: str) -> None:
    """Create auth tables and seed default roles."""
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    engine = create_async_engine(db_url)
    async with engine.begin() as conn:
        await conn.run_sync(AuthBase.metadata.create_all)

    async_session = async_sessionmaker(engine, expire_on_commit=False)
    async with async_session() as session:
        count = await session.scalar(select(RoleDB).where(RoleDB.name == "admin"))
        if count is None:
            session.add_all([
                RoleDB(name="admin"),
                RoleDB(name="operator"),
                RoleDB(name="viewer"),
            ])
            await session.commit()
    await engine.dispose()
