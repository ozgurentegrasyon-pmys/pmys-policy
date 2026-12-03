from pathlib import Path
import os
from urllib.parse import unquote, urlparse
from .environment import LDAP_DJANGO, DB, LDAP as LDAP_API_CFG

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = os.environ["SECRET_KEY"]
DEBUG = os.getenv("DEBUG", "False").strip().lower() == "true"
ALLOWED_HOSTS = [
    host.strip()
    for host in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if host.strip()
]
CORS_ALLOW_ALL_ORIGINS = False
CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
    ).split(",")
    if origin.strip()
]
CORS_ALLOW_CREDENTIALS = True
CSRF_TRUSTED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CSRF_TRUSTED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
    ).split(",")
    if origin.strip()
]
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "corsheaders",
    "client",
    "policy",
    "user",
    "directory.apps.DirectoryConfig",
    "laps",
    "integration",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "integration.middleware.GatewayMiddleware",
    "config.presentation.BrowserPresentation",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
ROOT_URLCONF = "config.urls"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "config" / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]
WSGI_APPLICATION = "config.wsgi.application"
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": DB["NAME"],
        "USER": DB["USER"],
        "PASSWORD": DB["PASSWORD"],
        "HOST": DB["HOST"],
        "PORT": DB["PORT"],
    }
}
USE_DJANGO_AUTH_LDAP = True
try:
    import ldap as _python_ldap
    from django_auth_ldap.config import LDAPSearch
except Exception:
    USE_DJANGO_AUTH_LDAP = False
if USE_DJANGO_AUTH_LDAP:
    AUTHENTICATION_BACKENDS = [
        "django_auth_ldap.backend.LDAPBackend",
        "django.contrib.auth.backends.ModelBackend",
    ]
    AUTH_LDAP_SERVER_URI = LDAP_DJANGO["AUTH_LDAP_SERVER_URI"]
    AUTH_LDAP_BIND_DN = LDAP_DJANGO["AUTH_LDAP_BIND_DN"]
    AUTH_LDAP_BIND_PASSWORD = LDAP_DJANGO["AUTH_LDAP_BIND_PASSWORD"]
    AUTH_LDAP_USER_SEARCH = LDAPSearch(
        LDAP_DJANGO["AUTH_LDAP_USER_SEARCH_BASE"], _python_ldap.SCOPE_SUBTREE, "(uid=%(user)s)"
    )
    AUTH_LDAP_ALWAYS_UPDATE_USER = True
    AUTH_LDAP_CREATE_USERS = True
else:
    AUTHENTICATION_BACKENDS = ["django.contrib.auth.backends.ModelBackend"]
LDAP_API = {
    "SERVER_URI": LDAP_API_CFG["SERVER"],
    "BIND_DN": LDAP_API_CFG["USER_DN"],
    "BIND_PASSWORD": LDAP_API_CFG["PASSWORD"],
    "BASE_DN": LDAP_API_CFG["BASE_DN"],
    "ORG_BASE_OU": os.getenv("LDAP_ORG_BASE_OU", ""),
    "USER_PLACEMENT": os.getenv("LDAP_USER_PLACEMENT", "under_group"),
    "GROUP_SCHEMA": os.getenv("LDAP_GROUP_SCHEMA", "groupOfNames"),
    "LOCK_METHOD": os.getenv("LDAP_AUTH_LOCK_METHOD", "ppolicy"),
}
LDAP_SYNC_INTERVAL = 60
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
STATIC_URL = "/apps/policy/static/"
STATIC_ROOT = BASE_DIR / "static"
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
REST_FRAMEWORK = {
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 50,
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}


PMYS_INTERNAL_TOKEN = os.environ["PMYS_INTERNAL_TOKEN"]
PMYS_CONTROL_URL = os.getenv("PMYS_CONTROL_URL", "http://pmys-main:8080")
LDAP_SYNC_INTERVAL = int(os.getenv("LDAP_SYNC_INTERVAL", "60"))
AUTH_LDAP_SERVER_URI = LDAP_DJANGO["AUTH_LDAP_SERVER_URI"]
AUTH_LDAP_BIND_DN = LDAP_DJANGO["AUTH_LDAP_BIND_DN"]
AUTH_LDAP_BIND_PASSWORD = LDAP_DJANGO["AUTH_LDAP_BIND_PASSWORD"]
ALLOWED_HOSTS += ["policy", "pmys-policy", "testserver"]
if os.getenv("DATABASE_URL"):
    database_url = urlparse(os.environ["DATABASE_URL"])
    DATABASES["default"] = {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": unquote(database_url.path.lstrip("/")),
        "USER": unquote(database_url.username or ""),
        "PASSWORD": unquote(database_url.password or ""),
        "HOST": database_url.hostname,
        "PORT": database_url.port or 5432,
    }
else:
    DATABASES["default"].update(
        {
            "NAME": os.getenv("POSTGRES_DB", DB["NAME"]),
            "USER": os.getenv("POSTGRES_USER", DB["USER"]),
            "PASSWORD": os.getenv("POSTGRES_PASSWORD", DB["PASSWORD"]),
            "HOST": os.getenv("POSTGRES_HOST", DB["HOST"]),
            "PORT": os.getenv("POSTGRES_PORT", DB["PORT"]),
        }
    )
if os.getenv("PMYS_TEST_DB"):
    DATABASES = {
        "default": {"ENGINE": "django.db.backends.sqlite3", "NAME": os.environ["PMYS_TEST_DB"]}
    }
