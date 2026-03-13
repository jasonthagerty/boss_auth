"""Optional middleware for session refresh."""

from __future__ import annotations

from starlette.types import ASGIApp, Receive, Scope, Send


class SessionRefreshMiddleware:
    """No-op middleware placeholder. Session refresh is handled inline in AuthManager."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)
