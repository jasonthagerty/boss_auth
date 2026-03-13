"""Admin user management routes."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from boss_auth.crypto import hash_password
from boss_auth.dependencies import CurrentUser
from boss_auth.manager import AuthManager
from boss_auth.models import RoleDB, SessionDB, UserDB, UserRoleDB

audit = logging.getLogger("boss_auth.audit")


class CreateUserRequest(BaseModel):
    username: str
    password: str
    roles: list[str] = ["viewer"]


class UpdateUserRequest(BaseModel):
    is_active: bool | None = None
    roles: list[str] | None = None


def make_users_router(manager: AuthManager) -> APIRouter:
    router = APIRouter(prefix="/users")

    @router.get("")
    async def list_users(
        request: Request,
        _admin: CurrentUser = Depends(manager.require_role("admin")),
    ) -> list[dict[str, object]]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(
                select(UserDB).options(
                    selectinload(UserDB.roles).selectinload(UserRoleDB.role)
                )
            )
            users = result.scalars().all()
        return [
            {
                "id": u.id,
                "username": u.username,
                "is_active": u.is_active,
                "roles": [ur.role.name for ur in u.roles],
                "last_login": u.last_login.isoformat() if u.last_login else None,
                "created_at": u.created_at.isoformat(),
            }
            for u in users
        ]

    @router.post("")
    async def create_user(
        body: CreateUserRequest,
        _admin: CurrentUser = Depends(manager.require_role("admin")),
    ) -> dict[str, str]:
        if len(body.password) < manager.config.min_password_length:
            raise HTTPException(
                status_code=400,
                detail=f"Password too short (min {manager.config.min_password_length})",
            )

        db_factory = manager.get_session()
        async with db_factory() as db:
            existing = await db.scalar(
                select(UserDB).where(UserDB.username == body.username)
            )
            if existing:
                raise HTTPException(status_code=409, detail="Username already exists")

            user = UserDB(
                username=body.username, hashed_password=hash_password(body.password)
            )
            db.add(user)
            await db.flush()

            for role_name in body.roles:
                role = await db.scalar(select(RoleDB).where(RoleDB.name == role_name))
                if role:
                    db.add(UserRoleDB(user_id=user.id, role_id=role.id))

            await db.commit()
            audit.info(
                "user_created",
                extra={
                    "event": "user_created",
                    "username": body.username,
                    "success": True,
                },
            )
            return {"id": user.id, "username": user.username}

    @router.put("/{user_id}")
    async def update_user(
        user_id: str,
        body: UpdateUserRequest,
        _admin: CurrentUser = Depends(manager.require_role("admin")),
    ) -> dict[str, str]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(
                select(UserDB)
                .where(UserDB.id == user_id)
                .options(selectinload(UserDB.roles))
            )
            user = result.scalar_one_or_none()
            if user is None:
                raise HTTPException(status_code=404)

            if body.is_active is not None:
                user.is_active = body.is_active

            if body.roles is not None:
                for ur in user.roles:
                    await db.delete(ur)
                await db.flush()
                for role_name in body.roles:
                    role = await db.scalar(
                        select(RoleDB).where(RoleDB.name == role_name)
                    )
                    if role:
                        db.add(UserRoleDB(user_id=user.id, role_id=role.id))

            await db.commit()
            return {"message": "User updated"}

    @router.delete("/{user_id}")
    async def delete_user(
        user_id: str,
        current_admin: CurrentUser = Depends(manager.require_role("admin")),
    ) -> dict[str, str]:
        if user_id == current_admin.id:
            raise HTTPException(
                status_code=400, detail="Cannot delete your own account"
            )
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(select(UserDB).where(UserDB.id == user_id))
            user = result.scalar_one_or_none()
            if user is None:
                raise HTTPException(status_code=404)
            await db.delete(user)
            await db.commit()
        audit.info(
            "user_deleted",
            extra={"event": "user_deleted", "user_id": user_id, "success": True},
        )
        return {"message": "User deleted"}

    @router.post("/{user_id}/reset-password")
    async def reset_password(
        user_id: str,
        body: dict[str, str],
        _admin: CurrentUser = Depends(manager.require_role("admin")),
    ) -> dict[str, str]:
        new_password = body.get("password", "")
        if len(new_password) < manager.config.min_password_length:
            raise HTTPException(status_code=400, detail="Password too short")
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(select(UserDB).where(UserDB.id == user_id))
            user = result.scalar_one_or_none()
            if user is None:
                raise HTTPException(status_code=404)
            user.hashed_password = hash_password(new_password)
            await db.commit()
        return {"message": "Password reset"}

    @router.delete("/{user_id}/sessions")
    async def revoke_all_sessions(
        user_id: str,
        _admin: CurrentUser = Depends(manager.require_role("admin")),
    ) -> dict[str, str]:
        db_factory = manager.get_session()
        async with db_factory() as db:
            result = await db.execute(
                select(SessionDB).where(SessionDB.user_id == user_id)
            )
            sessions = result.scalars().all()
            for s in sessions:
                await db.delete(s)
            await db.commit()
        return {"message": f"Revoked {len(sessions)} session(s)"}

    return router
