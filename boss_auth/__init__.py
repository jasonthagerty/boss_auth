"""Boss Suite shared authentication library."""

from boss_auth.config import AuthConfig
from boss_auth.dependencies import CurrentUser
from boss_auth.manager import AuthManager

__all__ = ["AuthManager", "AuthConfig", "CurrentUser"]
