from contextlib import contextmanager
from django.conf import settings
from ldap3 import Server, Connection, ALL
from ldap3.core.exceptions import LDAPCommunicationError, LDAPException, LDAPResponseTimeoutError
from rest_framework.exceptions import APIException


class LDAPUnavailable(APIException):
    status_code = 503
    default_detail = "LDAP bağlantısı yapılandırılmadı veya sunucuya ulaşılamıyor"
    default_code = "ldap_unavailable"


@contextmanager
def ldap_conn(auto_bind=True):
    if not settings.AUTH_LDAP_SERVER_URI:
        raise LDAPUnavailable()
    try:
        server = Server(settings.AUTH_LDAP_SERVER_URI, get_info=ALL, connect_timeout=5)
        conn = Connection(
            server,
            user=settings.AUTH_LDAP_BIND_DN,
            password=settings.AUTH_LDAP_BIND_PASSWORD,
            auto_bind=auto_bind,
            receive_timeout=10,
        )
    except (LDAPException, OSError, ValueError):
        raise LDAPUnavailable() from None
    try:
        yield conn
    except (LDAPCommunicationError, LDAPResponseTimeoutError, OSError):
        raise LDAPUnavailable() from None
    finally:
        try:
            conn.unbind()
        except Exception:
            pass
