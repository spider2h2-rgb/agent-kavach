"""Authentication backend for the external MySQL `agent-kavach.user` table."""

from __future__ import annotations

import hashlib
import hmac
import logging
from typing import Any

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend
from django.contrib.auth.hashers import check_password, make_password
from django.contrib.auth.models import AbstractBaseUser
from django.db import OperationalError, ProgrammingError
from django.http import HttpRequest

from console.models import KavachUser

logger = logging.getLogger("agentguard.console")

_DJANGO_HASH_PREFIXES = (
    "pbkdf2_sha256$",
    "pbkdf2_sha1$",
    "argon2$",
    "scrypt$",
    "bcrypt_sha256$",
    "bcrypt$",
)
_BCRYPT_PREFIXES = ("$2a$", "$2b$", "$2y$")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def verify_kavach_password(
    raw_password: str,
    stored_password: str,
    *,
    allow_legacy_plaintext: bool,
) -> tuple[bool, bool]:
    """Verify a password against a stored `user.pass` value.

    Returns ``(is_valid, used_legacy_plaintext)``.
    """
    if not raw_password or not stored_password:
        return False, False

    if stored_password.startswith(_DJANGO_HASH_PREFIXES):
        return check_password(raw_password, stored_password), False

    if stored_password.startswith(_BCRYPT_PREFIXES) and len(stored_password) >= 59:
        try:
            import bcrypt  # type: ignore[import-not-found]
        except ImportError:
            logger.warning(
                "Stored password uses bcrypt format, but the 'bcrypt' package is not installed."
            )
            return False, False
        try:
            ok = bool(bcrypt.checkpw(raw_password.encode("utf-8"), stored_password.encode("utf-8")))
        except ValueError:
            return False, False
        return ok, False

    if len(stored_password) == 64 and all(ch in _HEX_CHARS for ch in stored_password):
        digest = hashlib.sha256(raw_password.encode("utf-8")).hexdigest()
        return hmac.compare_digest(digest, stored_password.lower()), False

    if allow_legacy_plaintext:
        if hmac.compare_digest(raw_password, stored_password):
            return True, True
        return False, False

    return False, False


class KavachUserBackend(BaseBackend):
    """Authenticate Django Console users against the existing `user` table."""

    def authenticate(
        self,
        request: HttpRequest | None,
        username: str | None = None,
        password: str | None = None,
        **kwargs: Any,
    ) -> AbstractBaseUser | None:
        raw_identifier = username if username is not None else kwargs.get("email")
        identifier = raw_identifier.strip() if isinstance(raw_identifier, str) else ""
        if not identifier or not isinstance(password, str) or not password:
            return None

        try:
            kavach_user = KavachUser.objects.filter(username=identifier).first()
            if kavach_user is None:
                kavach_user = KavachUser.objects.filter(email__iexact=identifier).first()
        except (OperationalError, ProgrammingError):
            return None

        if kavach_user is None:
            return None

        allow_legacy = bool(
            getattr(settings, "AGENTGUARD_ALLOW_LEGACY_PLAINTEXT_PASS", settings.DEBUG)
        )
        is_valid, used_legacy = verify_kavach_password(
            password,
            kavach_user.password_value or "",
            allow_legacy_plaintext=allow_legacy,
        )
        if not is_valid:
            return None

        if used_legacy:
            logger.warning(
                "Authenticated KavachUser id=%s username=%r using legacy plaintext password; "
                "migrate stored hashes to PBKDF2/Argon2/bcrypt.",
                kavach_user.id,
                kavach_user.username,
            )
            if getattr(settings, "AGENTGUARD_UPGRADE_LEGACY_PASSWORDS", False):
                kavach_user.password_value = make_password(password)
                kavach_user.save(update_fields=["password_value"])

        user_model = get_user_model()
        django_user, created = user_model.objects.get_or_create(
            username=kavach_user.username,
            defaults={
                "email": kavach_user.email or "",
                "is_active": True,
            },
        )
        if created:
            django_user.set_unusable_password()
            django_user.save(update_fields=["password"])
        elif kavach_user.email and django_user.email != kavach_user.email:
            django_user.email = kavach_user.email
            django_user.save(update_fields=["email"])

        if not django_user.is_active:
            return None
        return django_user

    def get_user(self, user_id: Any) -> AbstractBaseUser | None:
        user_model = get_user_model()
        try:
            user = user_model.objects.get(pk=user_id)
        except user_model.DoesNotExist:
            return None
        return user if user.is_active else None
