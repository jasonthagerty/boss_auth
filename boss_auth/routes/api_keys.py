"""API key CRUD routes."""

from __future__ import annotations

import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from boss_auth.crypto import generate_api_key
from boss_auth.dependencies import CurrentUser
from boss_auth.manager import AuthManager
from boss_auth.models import ApiKeyDB

audit = logging.getLogger("boss_auth.audit")


class CreateApiKeyRequest(BaseModel):
    name: str
    expires_at: str | None = None  # ISO datetime string or None


def make_api_keys_router(manager: AuthManager) -> APIRouter:
    router = APIRouter(prefix="/api-keys")

    @router.get("")
    async def list_api_keys(
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> list[dict[str, object]]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            if current_user.is_admin:
                result = await db.execute(select(ApiKeyDB))
            else:
                result = await db.execute(
                    select(ApiKeyDB).where(ApiKeyDB.user_id == current_user.id)
                )
            keys = result.scalars().all()
        return [
            {
                "id": k.id,
                "name": k.name,
                "key_prefix": k.key_prefix,
                "is_active": k.is_active,
                "expires_at": k.expires_at.isoformat() if k.expires_at else None,
                "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
                "created_at": k.created_at.isoformat(),
                "user_id": k.user_id,
            }
            for k in keys
        ]

    @router.post("")
    async def create_api_key_route(
        body: CreateApiKeyRequest,
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> dict[str, str]:
        full_key, prefix, key_hash = generate_api_key()

        expires = None
        if body.expires_at:
            expires = datetime.fromisoformat(body.expires_at)

        db_factory = manager.get_session()
        async with db_factory() as db:
            key_row = ApiKeyDB(
                user_id=current_user.id,
                name=body.name,
                key_hash=key_hash,
                key_prefix=prefix,
                expires_at=expires,
            )
            db.add(key_row)
            await db.commit()

        audit.info(
            "api_key_created",
            extra={
                "event": "api_key_created",
                "user_id": current_user.id,
                "name": body.name,
                "success": True,
            },
        )
        return {
            "id": key_row.id,
            "key": full_key,
            "key_prefix": prefix,
            "name": body.name,
        }

    @router.delete("/{key_id}")
    async def revoke_api_key(
        key_id: str,
        current_user: CurrentUser = Depends(manager.require_auth()),
    ) -> dict[str, str]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(select(ApiKeyDB).where(ApiKeyDB.id == key_id))
            key_row = result.scalar_one_or_none()
            if key_row is None:
                raise HTTPException(status_code=404)
            if key_row.user_id != current_user.id and not current_user.is_admin:
                raise HTTPException(status_code=403)
            await db.delete(key_row)
            await db.commit()
        audit.info(
            "api_key_revoked",
            extra={
                "event": "api_key_revoked",
                "user_id": current_user.id,
                "key_id": key_id,
                "success": True,
            },
        )
        return {"message": "API key revoked"}

    return router
