import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=False)
load_dotenv(BASE_DIR.parent / ".env", override=False)
RABBITMQ = {
    "URL": os.getenv("RABBITMQ_URL", ""),
    "HOST": os.getenv("RABBITMQ_HOST", "127.0.0.1"),
    "PORT": int(os.getenv("RABBITMQ_PORT", "5672")),
    "USER": os.getenv("RABBITMQ_USER", ""),
    "PASS": os.getenv("RABBITMQ_PASS", ""),
}
DB = {
    "NAME": os.getenv("DB_NAME", "pmysdb"),
    "USER": os.getenv("DB_USER", "pmysuser"),
    "PASSWORD": os.getenv("DB_PASS", ""),
    "HOST": os.getenv("DB_HOST", "127.0.0.1"),
    "PORT": os.getenv("DB_PORT", "5432"),
}
LDAP_SERVER_URI = os.getenv("LDAP_SERVER", "ldap://127.0.0.1:389")
LDAP = {
    "SERVER": LDAP_SERVER_URI,
    "USER_DN": os.getenv("LDAP_USER_DN", ""),
    "PASSWORD": os.getenv("LDAP_PASSWORD", ""),
    "BASE_DN": os.getenv("LDAP_BASE_DN", "dc=example,dc=org"),
}
LDAP_DJANGO = {
    "AUTH_LDAP_SERVER_URI": LDAP_SERVER_URI,
    "AUTH_LDAP_BIND_DN": LDAP["USER_DN"],
    "AUTH_LDAP_BIND_PASSWORD": LDAP["PASSWORD"],
    "AUTH_LDAP_USER_SEARCH_BASE": LDAP["BASE_DN"],
    "AUTH_LDAP_USER_PLACEMENT": os.getenv("LDAP_USER_PLACEMENT", "under_group"),
    "AUTH_GROUP_SCHEMA": os.getenv("LDAP_GROUP_SCHEMA", "groupOfNames"),
    "AUTH_LOCK_METHOD": os.getenv("LDAP_AUTH_LOCK_METHOD", "ppolicy"),
}
