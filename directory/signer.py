import base64
import hashlib
import json

from cryptography.fernet import Fernet
from django.conf import settings


def _cipher():
    key = hashlib.sha256(("pmys.ldap.import." + settings.SECRET_KEY).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def sign_plan(plan):
    return _cipher().encrypt(json.dumps(plan, ensure_ascii=False).encode()).decode()


def unsign_plan(token):
    return json.loads(_cipher().decrypt(token.encode(), ttl=3600))
