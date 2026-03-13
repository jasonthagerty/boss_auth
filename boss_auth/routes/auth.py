"""Login, logout, me, change-password, sessions routes."""

from __future__ import annotations

import logging
import pathlib
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from boss_auth.crypto import (
    hash_password,
    make_totp_pending_cookie,
    parse_session_cookie,
    verify_password,
    verify_totp_pending_cookie,
)
from boss_auth.dependencies import CurrentUser
from boss_auth.manager import AuthManager
from boss_auth.models import SessionDB, UserDB, UserRoleDB

audit = logging.getLogger("boss_auth.audit")

_TEMPLATES_DIR = pathlib.Path(__file__).parent.parent.parent / "templates"
_templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))


def _validate_next(next_url: str | None) -> str:
    """Validate open-redirect safe next URL."""
    if not next_url:
        return "/"
    if not next_url.startswith("/") or next_url.startswith("//"):
        return "/"
    if next_url.startswith("/auth/login"):
        return "/"
    return next_url


def make_auth_router(manager: AuthManager) -> APIRouter:
    router = APIRouter()

    @router.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request, next: str = "/") -> HTMLResponse:
        return _templates.TemplateResponse(
            request,
            "login.html",
            {"config": manager.config, "next": _validate_next(next), "error": None},
        )

    @router.post("/login")
    async def login_submit(
        request: Request,
        response: Response,
        username: str = Form(...),
        password: str = Form(...),
        next: str = Form(default="/"),
    ) -> Response:
        safe_next = _validate_next(next)
        db_factory = manager.get_session()

        async with db_factory() as db:
            result = await db.execute(
                select(UserDB)
                .where(UserDB.username == username)
                .options(selectinload(UserDB.roles).selectinload(UserRoleDB.role))
            )
            user = result.scalar_one_or_none()

        ip = request.client.host if request.client else None
        ua = request.headers.get("User-Agent")

        if user is None or not user.is_active:
            audit.warning(
                "login_failure",
                extra={
                    "event": "login_failure",
                    "username": username,
                    "ip": ip,
                    "success": False,
                    "detail": "user_not_found",
                },
            )
            return _templates.TemplateResponse(
                request,
                "login.html",
                {
                    "config": manager.config,
                    "next": safe_next,
                    "error": "Invalid credentials or account locked",
                },
                status_code=401,
            )

        # Check lockout (SQLite returns naive datetimes; normalize)
        if user.locked_until:
            locked = user.locked_until if user.locked_until.tzinfo else user.locked_until.replace(tzinfo=UTC)
            if datetime.now(UTC) < locked:
                audit.warning(
                    "login_locked",
                    extra={
                        "event": "login_locked",
                        "username": username,
                        "user_id": user.id,
                        "ip": ip,
                        "success": False,
                        "detail": "account_locked",
                    },
                )
                return _templates.TemplateResponse(
                    request,
                    "login.html",
                    {
                        "config": manager.config,
                        "next": safe_next,
                        "error": "Invalid credentials or account locked",
                    },
                    status_code=401,
                )

        if not verify_password(password, user.hashed_password):
            async with db_factory() as db:
                result = await db.execute(select(UserDB).where(UserDB.id == user.id))
                db_user = result.scalar_one()
                db_user.failed_login_attempts += 1
                if db_user.failed_login_attempts >= manager.config.max_failed_attempts:
                    db_user.locked_until = datetime.now(UTC) + timedelta(
                        minutes=manager.config.lockout_minutes
                    )
                await db.commit()
            audit.warning(
                "login_failure",
                extra={
                    "event": "login_failure",
                    "username": username,
                    "user_id": user.id,
                    "ip": ip,
                    "success": False,
                    "detail": "bad_password",
                },
            )
            return _templates.TemplateResponse(
                request,
                "login.html",
                {
                    "config": manager.config,
                    "next": safe_next,
                    "error": "Invalid credentials or account locked",
                },
                status_code=401,
            )

        # Reset failed attempts
        async with db_factory() as db:
            result = await db.execute(select(UserDB).where(UserDB.id == user.id))
            db_user = result.scalar_one()
            db_user.failed_login_attempts = 0
            db_user.locked_until = None
            db_user.last_login = datetime.now(UTC)
            await db.commit()

        # Check if TOTP is enabled
        from boss_auth.models import TotpConfigDB

        async with db_factory() as db:
            totp_result = await db.execute(
                select(TotpConfigDB).where(
                    TotpConfigDB.user_id == user.id,
                    TotpConfigDB.is_enabled == True,  # noqa: E712
                )
            )
            totp_config = totp_result.scalar_one_or_none()

        if totp_config:
            # Set pending cookie and redirect to TOTP challenge
            pending_cookie = make_totp_pending_cookie(
                user.id, manager.config.secret_key
            )
            redir = RedirectResponse(url=f"/auth/totp?next={safe_next}", status_code=302)
            redir.set_cookie(
                "boss_totp_pending", pending_cookie, httponly=True, samesite="lax", max_age=300
            )
            return redir

        # Create full session
        redir = RedirectResponse(url=safe_next, status_code=302)
        await manager.create_session_cookie(redir, user.id, ip=ip, user_agent=ua)
        audit.info(
            "login_success",
            extra={
                "event": "login_success",
                "username": username,
                "user_id": user.id,
                "ip": ip,
                "success": True,
            },
        )
        return redir

    @router.get("/totp", response_class=HTMLResponse)
    async def totp_challenge_page(request: Request, next: str = "/") -> HTMLResponse:
        pending = request.cookies.get("boss_totp_pending", "")
        user_id = verify_totp_pending_cookie(
            pending, manager.config.secret_key
        )
        if not user_id:
            return RedirectResponse(url="/auth/login")  # type: ignore[return-value]
        return _templates.TemplateResponse(
            request,
            "totp_challenge.html",
            {
                "config": manager.config,
                "next": _validate_next(next),
                "error": None,
            },
        )

    @router.post("/totp")
    async def totp_challenge_submit(
        request: Request,
        response: Response,
        code: str = Form(...),
        next: str = Form(default="/"),
    ) -> Response:
        pending = request.cookies.get("boss_totp_pending", "")
        user_id = verify_totp_pending_cookie(
            pending, manager.config.secret_key
        )
        safe_next = _validate_next(next)

        if not user_id:
            return RedirectResponse(url="/auth/login", status_code=302)

        from boss_auth.crypto import decrypt_totp_secret, verify_token, verify_totp_code
        from boss_auth.models import TotpBackupCodeDB, TotpConfigDB

        db_factory = manager.get_session()

        ip = request.client.host if request.client else None

        async with db_factory() as db:
            result = await db.execute(
                select(TotpConfigDB).where(
                    TotpConfigDB.user_id == user_id,
                    TotpConfigDB.is_enabled == True,  # noqa: E712
                )
            )
            totp_cfg = result.scalar_one_or_none()

            if totp_cfg is None:
                return RedirectResponse(url=safe_next, status_code=302)

            # Try TOTP code
            secret = decrypt_totp_secret(
                totp_cfg.secret_enc, manager.config.secret_key
            )
            verified = False

            if len(code) == 6 and code.isdigit():
                verified = verify_totp_code(secret, code)
                if verified:
                    audit.info(
                        "totp_verified",
                        extra={
                            "event": "totp_verified",
                            "user_id": user_id,
                            "ip": ip,
                            "success": True,
                        },
                    )

            if not verified:
                # Try backup codes
                normalized = code.upper().replace("-", "").replace(" ", "")
                backup_result = await db.execute(
                    select(TotpBackupCodeDB).where(
                        TotpBackupCodeDB.user_id == user_id,
                        TotpBackupCodeDB.used_at == None,  # noqa: E711
                    )
                )
                backup_codes = backup_result.scalars().all()
                for backup in backup_codes:
                    if verify_token(normalized, backup.code_hash):
                        backup.used_at = datetime.now(UTC)
                        await db.commit()
                        verified = True
                        audit.info(
                            "backup_code_used",
                            extra={
                                "event": "backup_code_used",
                                "user_id": user_id,
                                "ip": ip,
                                "success": True,
                            },
                        )
                        break

        if not verified:
            audit.warning(
                "totp_failed",
                extra={
                    "event": "totp_failed",
                    "user_id": user_id,
                    "ip": ip,
                    "success": False,
                },
            )
            return _templates.TemplateResponse(
                request,
                "totp_challenge.html",
                {
                    "config": manager.config,
                    "next": safe_next,
                    "error": "Invalid code",
                },
                status_code=401,
            )

        # Get user info for session
        async with db_factory() as db:
            result = await db.execute(select(UserDB).where(UserDB.id == user_id))
            user = result.scalar_one_or_none()
            if not user:
                return RedirectResponse(url="/auth/login", status_code=302)

        ua = request.headers.get("User-Agent")
        redir = RedirectResponse(url=safe_next, status_code=302)
        await manager.create_session_cookie(redir, user_id, ip=ip, user_agent=ua)
        redir.delete_cookie("boss_totp_pending")
        return redir

    @router.post("/logout")
    async def logout(request: Request, response: Response) -> Response:
        cookie = request.cookies.get(manager.config.cookie_name, "")
        parsed = parse_session_cookie(cookie)
        if parsed:
            session_id, _ = parsed
            db_factory = manager.get_session()
            async with db_factory() as db:
                result = await db.execute(
                    select(SessionDB).where(SessionDB.id == session_id)
                )
                row = result.scalar_one_or_none()
                if row:
                    await db.delete(row)
                    await db.commit()
            audit.info(
                "logout", extra={"event": "logout", "session_id": session_id}
            )
        redir = RedirectResponse(url="/auth/login", status_code=302)
        manager.delete_session_cookie(redir)
        return redir

    @router.get("/me")
    async def me(
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> dict[str, object]:
        return {
            "id": current_user.id,
            "username": current_user.username,
            "roles": current_user.roles,
        }

    @router.post("/change-password")
    async def change_password(
        current_user: CurrentUser = Depends(manager.require_auth()),
        current_password: str = Form(...),
        new_password: str = Form(...),
    ) -> dict[str, str]:
        if len(new_password) < manager.config.min_password_length:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Password must be at least "
                    f"{manager.config.min_password_length} characters"
                ),
            )

        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(select(UserDB).where(UserDB.id == current_user.id))
            user = result.scalar_one_or_none()
            if user is None or not verify_password(current_password, user.hashed_password):
                raise HTTPException(
                    status_code=400, detail="Current password is incorrect"
                )
            user.hashed_password = hash_password(new_password)
            await db.commit()
        audit.info(
            "password_changed",
            extra={
                "event": "password_changed",
                "user_id": current_user.id,
                "success": True,
            },
        )
        return {"message": "Password changed successfully"}

    @router.get("/sessions")
    async def list_sessions(
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> list[dict[str, object]]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(
                select(SessionDB).where(SessionDB.user_id == current_user.id)
            )
            sessions = result.scalars().all()
        return [
            {
                "id": s.id,
                "created_at": s.created_at.isoformat(),
                "expires_at": s.expires_at.isoformat(),
                "last_seen": s.last_seen.isoformat(),
                "ip": s.ip,
                "user_agent": s.user_agent,
            }
            for s in sessions
        ]

    @router.delete("/sessions/{session_id}")
    async def revoke_session(
        session_id: str,
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> dict[str, str]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(
                select(SessionDB).where(
                    SessionDB.id == session_id,
                    SessionDB.user_id == current_user.id,
                )
            )
            row = result.scalar_one_or_none()
            if row is None:
                raise HTTPException(status_code=404)
            await db.delete(row)
            await db.commit()
        return {"message": "Session revoked"}

    return router
