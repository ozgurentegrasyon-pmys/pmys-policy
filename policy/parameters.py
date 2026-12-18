import json
import re
from functools import lru_cache
from pathlib import Path

from django.utils.crypto import salted_hmac
from rest_framework.exceptions import APIException, ValidationError


class AssignmentConflict(APIException):
    status_code = 409
    default_detail = "Atamalar değişti. Güncel listeyi kontrol edip yeniden deneyin."


SECRET_FIELDS = {"password", "password_hash", "secret", "token"}


@lru_cache(maxsize=1)
def sample_values():
    fixture = Path(__file__).resolve().parents[1] / "integration" / "fixtures" / "policy_seed.json"
    return frozenset(
        value
        for row in json.loads(fixture.read_text(encoding="utf-8"))
        for key, value in row["fields"].get("parameters", {}).items()
        if key in {"password", "password_hash"} and isinstance(value, str) and value
    )


def assignment_warning(parameters):
    for key, message in (
        ("password", "Atamadan önce örnek yönetici parolasını değiştirin."),
        ("password_hash", "Atamadan önce kendi GRUB parola özetinizi girin."),
    ):
        value = (parameters or {}).get(key)
        if isinstance(value, str) and value and value in sample_values():
            return message
    return ""


def public_parameters(values):
    if not isinstance(values, dict):
        return {}
    return {key: "" if key.casefold() in SECRET_FIELDS else value for key, value in values.items()}


def revision(policy):
    data = json.dumps(
        [policy.pk, policy.name, policy.description, policy.policy_type_id, policy.parameters],
        sort_keys=True,
    )
    return salted_hmac("policy.revision", data, algorithm="sha256").hexdigest()


def validate_parameters(kind, values, previous):
    if not isinstance(values, dict):
        raise ValidationError({"detail": "Politika parametreleri bir JSON nesnesi olmalıdır."})
    params = dict(values)
    for key in SECRET_FIELDS:
        if previous.get(key) and not params.get(key):
            params[key] = previous[key]
        if key in params and not isinstance(params[key], str):
            raise ValidationError({"detail": "Parola alanına metin girin."})
    warning = assignment_warning(params)
    if warning and any(params.get(key) != previous.get(key) for key in ("password", "password_hash")):
        raise ValidationError({"detail": warning})
    if kind in {"apply_auto_lock_screen", "apply_screensaver_timeout"}:
        minute = str(params.get("minute", ""))
        if not re.fullmatch("[0-9]{1,8}", minute) or int(minute) > (2**32 - 1) // 60:
            raise ValidationError({"detail": "Süreyi dakika cinsinden geçerli bir tam sayı olarak girin."})
        params["minute"] = minute
    elif kind == "apply_ssh_port_change":
        port = str(params.get("Port", ""))
        if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535 or int(port) == 22:
            raise ValidationError({"detail": "22 dışında, 1 ile 65535 arasında bir SSH bağlantı noktası girin."})
        params["Port"] = str(int(port))
    elif kind == "apply_root_account_access":
        if params.get("action") == "lock":
            params.pop("password", None)
        elif params.get("action") != "set_password":
            raise ValidationError({"detail": "Hesap işlemi için lock veya set_password seçin."})
        elif not params.get("password", "").strip():
            raise ValidationError({"detail": "Yeni yönetici parolasını girin."})
    elif kind == "enforce_bootloader_password":
        if not str(params.get("grub_user") or "").strip() or not params.get("password_hash", "").startswith("grub.pbkdf2.sha512."):
            raise ValidationError({"detail": "GRUB kullanıcı adı ve geçerli bir GRUB PBKDF2 parola özeti girin."})
    return params
