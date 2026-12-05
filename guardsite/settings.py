"""Django settings for AgentGuard guardsite (secure production defaults)."""

from __future__ import annotations

import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent

_DEV_FALLBACK_SECRET_KEY = "agentguard-dev-only-change-in-production-9f8a7b6c5d4e3f2a1b"
_PLACEHOLDER_PREFIXES = ("replace-with-", "change-me", "changeme", "your-secret")

DEBUG = os.environ.get("DJANGO_DEBUG", "false").strip().lower() in {"1", "true", "yes", "on"}

_env_secret = os.environ.get("DJANGO_SECRET_KEY", "").strip()
if not DEBUG:
    if (
        not _env_secret
        or _env_secret == _DEV_FALLBACK_SECRET_KEY
        or _env_secret.lower().startswith(_PLACEHOLDER_PREFIXES)
    ):
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY must be set to a strong unique secret when DJANGO_DEBUG is false."
        )
    SECRET_KEY = _env_secret
else:
    SECRET_KEY = _env_secret or _DEV_FALLBACK_SECRET_KEY

_raw_hosts = os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1,testserver")
ALLOWED_HOSTS = [h.strip() for h in _raw_hosts.split(",") if h.strip()]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "console",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "guardsite.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "guardsite.wsgi.application"
ASGI_APPLICATION = "guardsite.asgi.application"

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.environ.get("AGENTGUARD_DB_PATH", str(BASE_DIR / "db.sqlite3")),
        "OPTIONS": {"timeout": 20},
    }
}

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGIN_URL = "/accounts/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/accounts/login/"

# Security hardening defaults (enforced when DEBUG=False)
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
SECURE_REFERRER_POLICY = "same-origin"
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"

if not DEBUG:
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    SECURE_HSTS_SECONDS = int(os.environ.get("DJANGO_SECURE_HSTS_SECONDS", "31536000"))
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = True
    SECURE_SSL_REDIRECT = (
        os.environ.get("DJANGO_SECURE_SSL_REDIRECT", "false").strip().lower()
        in {"1", "true", "yes", "on"}
    )
else:
    SESSION_COOKIE_SECURE = False
    CSRF_COOKIE_SECURE = False
    SECURE_HSTS_SECONDS = 0
    SECURE_HSTS_INCLUDE_SUBDOMAINS = False
    SECURE_HSTS_PRELOAD = False
    SECURE_SSL_REDIRECT = False

# AgentGuard-specific settings
AGENTGUARD_API_KEY = os.environ.get("AGENTGUARD_API_KEY", "").strip()
AGENTGUARD_POLICY_PATH = os.environ.get(
    "AGENTGUARD_POLICY_PATH",
    str(BASE_DIR / "examples" / "policies.yaml"),
)
AGENTGUARD_RATE_LIMIT_ENABLED = (
    os.environ.get("AGENTGUARD_RATE_LIMIT_ENABLED", "true").strip().lower()
    in {"1", "true", "yes", "on"}
)
AGENTGUARD_API_RATE_LIMIT = (
    int(os.environ.get("AGENTGUARD_API_RATE_MAX", "60")),
    int(os.environ.get("AGENTGUARD_API_RATE_WINDOW", "60")),
)
AGENTGUARD_LOGIN_RATE_LIMIT = (
    int(os.environ.get("AGENTGUARD_LOGIN_RATE_MAX", "10")),
    int(os.environ.get("AGENTGUARD_LOGIN_RATE_WINDOW", "300")),
)
