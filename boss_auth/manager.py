"""AuthManager -- central integration point for host apps."""

from __future__ import annotations

import logging
import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.routing import APIRouter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import selectinload

from boss_auth.config import AuthConfig
from boss_auth.crypto import hash_password
from boss_auth.dependencies import CurrentUser
from boss_auth.models import (
    ApiKeyDB,
    RoleDB,
    SessionDB,
    UserDB,
    UserRoleDB,
    create_auth_tables,
)

logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("boss_auth.audit")


class AuthManager:
    """
    Central auth manager. Host app usage:

        auth = AuthManager(config)
        # in lifespan:
        await auth.init()
        # register routes:
        app.include_router(auth.router, prefix="/auth")
        # protect routes:
        @app.get("/secret", dependencies=[Depends(auth.require_auth())])
        async def secret(): ...
    """

    def __init__(self, config: AuthConfig) -> None:
        self.config = config
        self._engine = create_async_engine(config.db_url)
        self._session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
            self._engine, expire_on_commit=False
        )
        self._router: APIRouter | None = None

    async def init(self) -> None:
        """Create tables, seed roles, bootstrap admin if needed."""
        await create_auth_tables(self.config.db_url)
        await self._bootstrap_admin()

    async def _bootstrap_admin(self) -> None:
        """Create default admin user if auth_users table is empty."""
        async with self._session_factory() as session:
            result = await session.scalar(select(UserDB).limit(1))
            if result is not None:
                return

            password = self.config.default_admin_password or secrets.token_urlsafe(16)
            if not self.config.default_admin_password:
                logger.warning(
                    "boss_auth: No users found. Created default admin user. "
                    "USERNAME=admin  PASSWORD=%s  -- change this immediately!",
                    password,
                )

            admin_role = await session.scalar(
                select(RoleDB).where(RoleDB.name == "admin")
            )
            if admin_role is None:
                return

            user = UserDB(
                username="admin",
                hashed_password=hash_password(password),
            )
            session.add(user)
            await session.flush()
            session.add(UserRoleDB(user_id=user.id, role_id=admin_role.id))
            await session.commit()

    def get_session(self) -> async_sessionmaker[AsyncSession]:
        return self._session_factory

    @property
    def router(self) -> APIRouter:
        if self._router is None:
            self._router = self._build_router()
        return self._router

    def _build_router(self) -> APIRouter:
        from boss_auth.routes.api_keys import make_api_keys_router
        from boss_auth.routes.auth import make_auth_router
        from boss_auth.routes.totp import make_totp_router
        from boss_auth.routes.users import make_users_router

        router = APIRouter(tags=["auth"])
        router.include_router(make_auth_router(self))
        router.include_router(make_api_keys_router(self))
        router.include_router(make_users_router(self))
        router.include_router(make_totp_router(self))
        return router

    # ------------------------------------------------------------------
    # Auth resolution
    # ------------------------------------------------------------------

    async def _resolve_user(self, request: Request) -> CurrentUser | None:
        """Try API key then session cookie. Returns None if not authenticated."""
        # 1. X-API-Key header
        api_key = request.headers.get("X-API-Key")
        if api_key:
            user = await self._resolve_api_key(api_key)
            if user:
                return user

        # 2. Authorization: Bearer header
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            user = await self._resolve_api_key(token)
            if user:
                return user

        # 3. ?token= query param (WebSocket support)
        token_param = request.query_params.get("token")
        if token_param:
            user = await self._resolve_api_key(token_param)
            if user:
                return user

        # 4. Session cookie
        cookie = request.cookies.get(self.config.cookie_name)
        if cookie:
            user = await self._resolve_session(cookie, request)
            if user:
                return user

        return None

    async def _resolve_api_key(self, full_key: str) -> CurrentUser | None:
        from boss_auth.crypto import split_api_key, verify_token

        parts = split_api_key(full_key)
        if not parts:
            return None
        prefix, secret = parts

        async with self._session_factory() as session:
            result = await session.execute(
                select(ApiKeyDB)
                .where(ApiKeyDB.key_prefix == prefix, ApiKeyDB.is_active == True)  # noqa: E712
                .options(
                    selectinload(ApiKeyDB.user)
                    .selectinload(UserDB.roles)
                    .selectinload(UserRoleDB.role)
                )
            )
            key_row = result.scalar_one_or_none()
            if key_row is None:
                return None

            # Check expiry (SQLite returns naive datetimes)
            _exp = key_row.expires_at
            if _exp and not _exp.tzinfo:
                _exp = _exp.replace(tzinfo=UTC)
            if _exp and datetime.now(UTC) > _exp:
                return None

            if not verify_token(secret, key_row.key_hash):
                return None

            # Update last_used
            key_row.last_used_at = datetime.now(UTC)
            await session.commit()

            user = key_row.user
            if not user.is_active:
                return None

            roles = [ur.role.name for ur in user.roles]
            return CurrentUser(
                id=user.id, username=user.username, roles=roles, is_api_key=True
            )

    async def _resolve_session(
        self, cookie: str, request: Request
    ) -> CurrentUser | None:
        from boss_auth.crypto import parse_session_cookie, verify_token

        parsed = parse_session_cookie(cookie)
        if not parsed:
            return None
        session_id, raw_token = parsed

        async with self._session_factory() as db:
            result = await db.execute(
                select(SessionDB)
                .where(SessionDB.id == session_id)
                .options(
                    selectinload(SessionDB.user)
                    .selectinload(UserDB.roles)
                    .selectinload(UserRoleDB.role)
                )
            )
            session_row = result.scalar_one_or_none()
            if session_row is None:
                return None

            _sess_exp = session_row.expires_at
            if _sess_exp and not _sess_exp.tzinfo:
                _sess_exp = _sess_exp.replace(tzinfo=UTC)
            if _sess_exp and datetime.now(UTC) > _sess_exp:
                return None

            if not verify_token(raw_token, session_row.token_hash):
                return None

            user = session_row.user
            if not user.is_active:
                return None

            # Refresh last_seen
            session_row.last_seen = datetime.now(UTC)
            await db.commit()

            roles = [ur.role.name for ur in user.roles]
            return CurrentUser(
                id=user.id, username=user.username, roles=roles
            )

    # ------------------------------------------------------------------
    # Dependency factories
    # ------------------------------------------------------------------

    def require_auth(self) -> Callable[..., CurrentUser]:
        """Return a FastAPI dependency that requires any valid auth."""
        manager = self

        async def _dep(request: Request) -> CurrentUser:
            user = await manager._resolve_user(request)
            if user is None:
                is_htmx = request.headers.get("HX-Request") == "true"
                if is_htmx:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        headers={"HX-Redirect": "/auth/login"},
                    )
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
            return user

        return _dep  # type: ignore[return-value]

    def require_role(self, role: str) -> Callable[..., CurrentUser]:
        """Return a dependency requiring a specific role (admin > operator > viewer)."""
        _require_auth = self.require_auth()
        role_hierarchy = {"viewer": 0, "operator": 1, "admin": 2}
        required_level = role_hierarchy.get(role, 99)

        async def _dep(
            current_user: CurrentUser = Depends(_require_auth),
        ) -> CurrentUser:
            user_level = max(
                (role_hierarchy.get(r, -1) for r in current_user.roles), default=-1
            )
            if user_level < required_level:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions",
                )
            return current_user

        return _dep  # type: ignore[return-value]

    def require_any_role(self, roles: list[str]) -> Callable[..., CurrentUser]:
        """Return a dependency requiring any one of the listed roles."""
        _require_auth = self.require_auth()

        async def _dep(
            current_user: CurrentUser = Depends(_require_auth),
        ) -> CurrentUser:
            if not current_user.has_any_role(roles):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Insufficient permissions",
                )
            return current_user

        return _dep  # type: ignore[return-value]

    async def create_session_cookie(
        self,
        response: Response,
        user_id: str,
        ip: str | None = None,
        user_agent: str | None = None,
    ) -> None:
        """Create session in DB and set cookie on response."""
        from boss_auth.crypto import (
            generate_session_token,
            hash_token,
            make_session_cookie,
        )

        session_id, raw_token = generate_session_token()
        token_hash = hash_token(raw_token)
        now = datetime.now(UTC)
        expires = now + timedelta(hours=self.config.session_ttl_hours)

        async with self._session_factory() as db:
            db.add(
                SessionDB(
                    id=session_id,
                    user_id=user_id,
                    token_hash=token_hash,
                    expires_at=expires,
                    ip=ip,
                    user_agent=user_agent,
                )
            )
            await db.commit()

        cookie_val = make_session_cookie(session_id, raw_token)
        response.set_cookie(
            self.config.cookie_name,
            cookie_val,
            httponly=True,
            samesite="lax",
            max_age=self.config.session_ttl_hours * 3600,
        )

    def delete_session_cookie(self, response: Response) -> None:
        response.delete_cookie(self.config.cookie_name)
