"""Public API for quart-security."""

from .core import Security
from .datastore import SQLAlchemyUserDatastore
from .decorators import auth_required, roles_required
from .models import RoleMixin, UserMixin
from .password import (
    hash_password,
    hash_password_async,
    verify_password,
    verify_password_async,
)
from .proxies import current_user
from .signals import (
    password_changed,
    tf_profile_changed,
    user_authenticated,
    user_logged_out,
    user_register_conflict,
    user_registered,
)
from .state import SecurityState, SQLAlchemyStateStore
from .utils import normalize_email, url_for_security
from .views import (
    SignIn,
    csrf_token,
    register_account,
    sign_in,
    verify_second_factor,
)

__all__ = [
    "Security",
    "SQLAlchemyUserDatastore",
    "SecurityState",
    "SQLAlchemyStateStore",
    "auth_required",
    "roles_required",
    "UserMixin",
    "RoleMixin",
    "hash_password",
    "hash_password_async",
    "verify_password",
    "verify_password_async",
    "current_user",
    "user_authenticated",
    "user_logged_out",
    "password_changed",
    "tf_profile_changed",
    "user_registered",
    "user_register_conflict",
    "url_for_security",
    "normalize_email",
    "SignIn",
    "sign_in",
    "verify_second_factor",
    "register_account",
    "csrf_token",
]
