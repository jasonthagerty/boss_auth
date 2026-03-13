"""FastAPI dependencies and CurrentUser dataclass."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class CurrentUser:
    """Resolved authenticated principal."""

    id: str
    username: str
    roles: list[str] = field(default_factory=list)
    is_api_key: bool = False  # True when authenticated via API key

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_any_role(self, roles: list[str]) -> bool:
        return any(r in self.roles for r in roles)

    @property
    def is_admin(self) -> bool:
        return "admin" in self.roles

    @property
    def is_operator(self) -> bool:
        return "operator" in self.roles or "admin" in self.roles

    @property
    def is_viewer(self) -> bool:
        return True  # any authenticated user is a viewer
