"""TOTP setup, enable, disable, backup codes routes."""

from __future__ import annotations

import base64
import io
import logging
import pathlib
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select

from boss_auth.crypto import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_backup_codes,
    generate_totp_secret,
    get_totp_uri,
    hash_token,
    make_totp_pending_cookie,
    verify_password,
    verify_totp_code,
    verify_totp_pending_cookie,
)
from boss_auth.dependencies import CurrentUser
from boss_auth.manager import AuthManager
from boss_auth.models import TotpBackupCodeDB, TotpConfigDB, UserDB

audit = logging.getLogger("boss_auth.audit")

_TEMPLATES_DIR = pathlib.Path(__file__).parent.parent.parent / "templates"
_templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))


def make_totp_router(manager: AuthManager) -> APIRouter:
    router = APIRouter(prefix="/totp")

    @router.get("/setup", response_class=HTMLResponse)
    async def totp_setup_page(
        request: Request,
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> HTMLResponse:
        import qrcode

        secret = generate_totp_secret()
        uri = get_totp_uri(
            secret, current_user.username, manager.config.totp_issuer
        )

        # Generate QR code as base64 PNG
        img = qrcode.make(uri)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        qr_b64 = base64.b64encode(buf.getvalue()).decode()

        # Encrypt and temporarily store in session via signed cookie
        encrypted = encrypt_totp_secret(
            secret, manager.config.secret_key
        )

        signed = make_totp_pending_cookie(
            f"setup:{encrypted}", manager.config.secret_key
        )

        response = _templates.TemplateResponse(
            request,
            "totp_setup.html",
            {
                "config": manager.config,
                "qr_b64": qr_b64,
                "secret": secret,
                "uri": uri,
            },
        )
        response.set_cookie(
            "boss_totp_setup", signed, httponly=True, samesite="lax", max_age=600
        )
        return response

    @router.post("/verify")
    async def totp_verify_and_enable(
        request: Request,
        code: str = Form(...),
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> dict[str, object]:
        setup_cookie = request.cookies.get("boss_totp_setup", "")
        payload = verify_totp_pending_cookie(
            setup_cookie, manager.config.secret_key
        )
        if not payload or not payload.startswith("setup:"):
            raise HTTPException(status_code=400, detail="TOTP setup session expired")

        encrypted_secret = payload[6:]
        secret = decrypt_totp_secret(
            encrypted_secret, manager.config.secret_key
        )

        if not verify_totp_code(secret, code):
            raise HTTPException(status_code=400, detail="Invalid code -- try again")

        db_factory = manager.get_session()
        async with db_factory() as db:
            # Delete existing config if any
            existing = await db.scalar(
                select(TotpConfigDB).where(TotpConfigDB.user_id == current_user.id)
            )
            if existing:
                await db.delete(existing)
                await db.flush()

            db.add(
                TotpConfigDB(
                    user_id=current_user.id,
                    secret_enc=encrypted_secret,
                    is_enabled=True,
                    enrolled_at=datetime.now(UTC),
                )
            )

            # Generate backup codes
            plaintext_codes = generate_backup_codes(8)
            for code_plain in plaintext_codes:
                db.add(
                    TotpBackupCodeDB(
                        user_id=current_user.id,
                        code_hash=hash_token(code_plain),
                    )
                )

            await db.commit()

        audit.info(
            "totp_enabled",
            extra={
                "event": "totp_enabled",
                "user_id": current_user.id,
                "success": True,
            },
        )
        return {
            "backup_codes": plaintext_codes,
            "message": "TOTP enabled -- save these backup codes!",
        }

    @router.post("/disable")
    async def totp_disable(
        current_password: str = Form(...),
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> dict[str, str]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            user = await db.scalar(
                select(UserDB).where(UserDB.id == current_user.id)
            )
            if user is None or not verify_password(
                current_password, user.hashed_password
            ):
                raise HTTPException(status_code=400, detail="Incorrect password")

            totp_cfg = await db.scalar(
                select(TotpConfigDB).where(TotpConfigDB.user_id == current_user.id)
            )
            if totp_cfg:
                await db.delete(totp_cfg)
            await db.commit()

        audit.info(
            "totp_disabled",
            extra={
                "event": "totp_disabled",
                "user_id": current_user.id,
                "success": True,
            },
        )
        return {"message": "TOTP disabled"}

    @router.post("/backup-codes/regenerate")
    async def regenerate_backup_codes(
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> dict[str, object]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(
                select(TotpBackupCodeDB).where(
                    TotpBackupCodeDB.user_id == current_user.id
                )
            )
            old_codes = result.scalars().all()
            for c in old_codes:
                await db.delete(c)
            await db.flush()

            plaintext_codes = generate_backup_codes(8)
            for code_plain in plaintext_codes:
                db.add(
                    TotpBackupCodeDB(
                        user_id=current_user.id,
                        code_hash=hash_token(code_plain),
                    )
                )
            await db.commit()

        return {
            "backup_codes": plaintext_codes,
            "message": "Backup codes regenerated -- save these!",
        }

    return router
