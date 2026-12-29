import json
import re
from functools import lru_cache
from pathlib import Path

from django.utils.crypto import salted_hmac
from rest_framework.exceptions import APIException, ValidationError

from .agent_parameters import checked
from .capabilities import SUPPORTED
from .models import Policy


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


REQUIRED_PARAMETERS = {
    "audit_gpg_keys": ("allowed_fingerprints",),
    "check_package_pinning": ("package", "version"),
    "check_required_software": ("required",),
    "check_module_disabled": ("module_name",),
    "check_network_module_disabled": ("module_name",),
    "ensure_package_is_removed": ("package_names",),
    "apply_chrony_authorized_timeserver": ("ntp_server",),
    "apply_systemd_timesyncd_authorized_timeserver": ("ntp_server",),
    "apply_sshd_ciphers": ("ciphers",),
    "apply_sshd_banner": ("BannerMessage",),
    "configure_message_of_the_day": ("banner_text",),
    "configure_local_login_banner": ("banner_text",),
    "configure_remote_login_banner": ("banner_text",),
}


def assignment_warning(parameters, kind=None):
    if not isinstance(parameters, dict):
        return "Politika parametrelerini kontrol edin."
    if kind in SUPPORTED:
        try:
            normalized = checked(kind, None, parameters)
            if kind == "apply_sshd_access" and not normalized:
                return "SSH erişimi için en az bir kullanıcı veya grup kuralı girin."
            for key in REQUIRED_PARAMETERS.get(kind, ()):
                value = normalized.get(key)
                if not value or isinstance(value, str) and not value.strip():
                    return f"Politika için {key} alanını doldurun."
        except ValueError as error:
            if kind in {"apply_auto_lock_screen", "apply_screensaver_timeout"}:
                return "Ekran kilidi süresi 1 ile 1440 dakika arasında olmalıdır."
            return str(error)
    if kind == "apply_root_account_access" and parameters.get("action") != "lock":
        password = parameters.get("password")
        if (
            parameters.get("action") != "set_password"
            or not isinstance(password, str)
            or not password.strip()
        ):
            return "Atamadan önce yönetici hesabı işlemini ve parolayı kontrol edin."
    if kind == "enforce_bootloader_password":
        value = parameters.get("password_hash")
        if (
            not str(parameters.get("grub_user") or "").strip()
            or not isinstance(value, str)
            or not value.startswith("grub.pbkdf2.sha512.")
        ):
            return "Atamadan önce GRUB kullanıcı adını ve parola özetini girin."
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
        [
            policy.pk,
            policy.name,
            policy.description,
            policy.policy_type_id,
            policy.parameters,
            policy.policy_type.name,
            policy.policy_type.parameters,
            policy.policy_type.is_cis,
        ],
        sort_keys=True,
    )
    return salted_hmac("policy.revision", data, algorithm="sha256").hexdigest()


def reviewed_policies(selected, removed=()):
    expected = {policy.pk: revision(policy) for policy in selected}
    ids = expected.keys() | set(removed)
    rows = {
        row.pk: row
        for row in Policy.objects.select_for_update(of=("self",))
        .select_related("policy_type")
        .filter(pk__in=ids)
        .order_by("pk")
    }
    if rows.keys() != ids or any(revision(rows[pk]) != value for pk, value in expected.items()):
        raise AssignmentConflict(
            "Seçilen politika değişti veya silindi. Güncel listeyi kontrol edin."
        )
    return rows


def check_revisions(policies, expected):
    if expected is None:
        return
    current = {str(policy.pk): revision(policy) for policy in policies}
    if not isinstance(expected, dict) or current.keys() != expected.keys():
        raise ValidationError({"detail": "Seçilen politikaların sürüm bilgilerini kontrol edin."})
    if current != expected:
        raise AssignmentConflict(
            "Seçilen politikalardan biri değişti. Güncel kaydı inceleyip yeniden deneyin."
        )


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
    if warning and any(
        params.get(key) != previous.get(key) for key in ("password", "password_hash")
    ):
        raise ValidationError({"detail": warning})
    if kind in {"apply_auto_lock_screen", "apply_screensaver_timeout"}:
        minute = str(params.get("minute", ""))
        if not re.fullmatch("[0-9]{1,6}", minute) or not 1 <= int(minute) <= 1440:
            raise ValidationError(
                {"detail": "Ekran kilidi süresi 1 ile 1440 dakika arasında olmalıdır."}
            )
        params["minute"] = minute
    elif kind == "apply_ssh_port_change":
        port = str(params.get("Port", ""))
        if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535 or int(port) == 22:
            raise ValidationError(
                {"detail": "22 dışında, 1 ile 65535 arasında bir SSH bağlantı noktası girin."}
            )
        params["Port"] = str(int(port))
    elif kind == "apply_root_account_access":
        if params.get("action") == "lock":
            params.pop("password", None)
        elif params.get("action") != "set_password":
            raise ValidationError({"detail": "Hesap işlemi için lock veya set_password seçin."})
        elif not params.get("password", "").strip():
            raise ValidationError({"detail": "Yeni yönetici parolasını girin."})
    elif kind == "enforce_bootloader_password":
        if not str(params.get("grub_user") or "").strip() or not params.get(
            "password_hash", ""
        ).startswith("grub.pbkdf2.sha512."):
            raise ValidationError(
                {"detail": "GRUB kullanıcı adı ve geçerli bir GRUB PBKDF2 parola özeti girin."}
            )
    if kind in SUPPORTED:
        warning = assignment_warning(params, kind)
        if warning:
            raise ValidationError({"detail": warning})
    return params
