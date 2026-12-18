from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from django.db import transaction
from django.db.models import Case, CharField, F, Q, When, Window
from django.db.models.fields.json import KT
from django.db.models.functions import RowNumber
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from client.models import Client
from integration.models import AgentTask
from integration.tasks import enqueue

from .models import LapsAccessLog, LapsAssignment, LapsPolicy, LapsSecret, LapsSecretHistory
from .utils import dec, enc


@dataclass
class RotationTarget:
    policy: LapsPolicy | None
    request_account: str | None
    account: str | None
    secret: LapsSecret | None
    source: str | None
    override: str

    @property
    def policy_id(self):
        if self.policy:
            return self.policy.pk
        return self.secret.policy_id if self.secret else None


def assignment_keys(client):
    return (("client", client.uuid), ("group", client.group_dn), ("org", client.organization_dn))


def rotation_targets(clients):
    if not clients:
        return {}
    identifiers = defaultdict(set)
    for client in clients:
        for kind, key in assignment_keys(client):
            if key:
                identifiers[kind].add(key)
    criteria = Q()
    for kind, keys in identifiers.items():
        criteria |= Q(target_type=kind, target_id__in=keys)
    assignments = {}
    for item in (
        LapsAssignment.objects.select_related("policy")
        .filter(criteria, enabled=True, policy__disabled=False)
        .order_by("-id")
    ):
        assignments.setdefault((item.target_type, item.target_id), item)
    default_policy = (
        LapsPolicy.objects.filter(disabled=False, is_default=True).order_by("-id").first()
    )
    secrets = defaultdict(dict)
    for secret in (
        LapsSecret.objects.filter(client__in=clients)
        .exclude(password_encrypted="")
        .defer("password_encrypted")
    ):
        secrets[secret.client_id][secret.account_name] = secret
    targets = {}
    for client in clients:
        candidates = secrets[client.pk]
        assignment = next(
            (assignments[k] for k in assignment_keys(client) if k in assignments), None
        )
        policy = assignment.policy if assignment else default_policy
        if policy:
            request_account = (
                assignment.account_name_override if assignment else ""
            ) or policy.account_name
            account = (
                policy.rename_admin_to
                if policy.rename_admin and policy.rename_admin_to
                else request_account
            )
            secret = candidates.get(account)
            if secret and secret.policy_id not in (None, policy.pk):
                secret = None
        elif len(candidates) == 1:
            secret = next(iter(candidates.values()))
            request_account = account = secret.account_name
        elif not candidates:
            secret = None
            request_account = account = "Administrator"
        else:
            secret = request_account = account = None
        source = assignment.target_type if assignment else ("default" if policy else None)
        override = assignment.account_name_override if assignment else ""
        targets[client.pk] = RotationTarget(
            policy, request_account, account, secret, source, override
        )
    return targets


def resolve_policy_for_client(client):
    return rotation_targets([client])[client.pk].policy


ROTATION_ERRORS = {
    "Varsayılan LAPS hesabı istemcide yerel yönetici olarak tanımlanmalıdır.": "İstemcideki LAPS hesabının sudo yetkisini kontrol edin.",
    "Parola döndürme HTTPS bağlantısı gerektirir.": "Ajan, parola yenilemek için panele HTTPS üzerinden bağlanmalıdır.",
    "Hesap yerel yönetici tarafından yetkilendirilmemiş.": "Hedef hesap, istemcideki LAPS izin listesinde bulunmuyor.",
    "Hesap yerel etkileşimli hesapla eşleşmiyor.": "Hedef hesap, istemcide uygun bir yerel kullanıcıyla eşleşmiyor.",
    "Kilitli veya parolasız bir hesap için parola döndürülemez.": "Hedef hesabın parolası kilitli veya hesapta parola yok.",
    "Hesap yeniden adlandırma desteklenmiyor.": "Ajan, hesabın yeniden adlandırılmasını desteklemiyor.",
    "Unsupported post-auth action": "Ajan, politikada seçilen yenileme sonrası işlemi desteklemiyor.",
    "Invalid local account name": "Yerel hesap adı geçersiz.",
    "Geçersiz hesap adı.": "Yerel hesap adı geçersiz.",
    "Password length must be between 8 and 128": "Politikadaki parola uzunluğu 8 ile 128 arasında olmalıdır.",
    "Password length must be between 16 and 128": "Politikadaki parola uzunluğu 16 ile 128 arasında olmalıdır.",
}


def public_rotation_error(error):
    reason = (error or "").removeprefix("ValueError: ")
    return ROTATION_ERRORS.get(
        reason,
        "Ajan parola yenilemeyi doğrulayamadı. Hedef hesabı ve ajan bağlantısını kontrol edin.",
    )


def populate_rotation_status(clients):
    targets = rotation_targets(clients)
    groups = defaultdict(list)
    for client in clients:
        target = targets[client.pk]
        client.has_secret = target.secret is not None
        client.expires_at = target.secret.expires_at if target.secret else None
        client.rotation_status = None
        client.rotation_error = None
        if target.account:
            groups[(target.policy_id, target.account)].append(client.pk)
    if not groups:
        return
    matches = Q()
    for (policy_id, account), ids in groups.items():
        matches |= Q(client_id__in=ids, payload__policy_id=policy_id, target_account=account)
    tasks = (
        AgentTask.objects.filter(action="set_local_admin_password")
        .annotate(
            target_account=Case(
                When(payload__rename__enabled=True, then=KT("payload__rename__new_name")),
                default=KT("payload__account"),
                output_field=CharField(),
            )
        )
        .filter(matches)
        .annotate(
            position=Window(
                RowNumber(),
                partition_by=[F("client_id")],
                order_by=[F("created_at").desc(), F("pk").desc()],
            )
        )
        .filter(position=1)
        .order_by()
    )
    by_id = {client.pk: client for client in clients}
    for row in tasks.values("client_id", "status", "error"):
        client = by_id[row["client_id"]]
        client.rotation_status = {
            "pending": "pending",
            "queued": "pending",
            "completed": "completed",
            "failed": "failed",
        }.get(row["status"])
        if client.rotation_status == "failed":
            client.rotation_error = public_rotation_error(row["error"])


@transaction.atomic
def rotate_now(client_id, by="", *, bulk=False):
    client = Client.objects.select_for_update().get(pk=client_id)
    target = rotation_targets([client])[client.pk]
    policy, account = target.policy, target.request_account
    if not account:
        raise ValueError(
            "Hedef hesap belirlenemedi. Yenilemek istediğiniz yerel hesabı bir LAPS politikasında belirtin."
        )
    rename_enabled = bool(policy and policy.rename_admin and policy.rename_admin_to)
    if rename_enabled and target.secret is not None:
        account = policy.rename_admin_to
        rename_enabled = False
    pending = AgentTask.objects.filter(
        client=client,
        action="set_local_admin_password",
        completed_at__isnull=True,
        payload__account=account,
    ).first()
    if pending:
        if pending.payload.get("policy_id") != target.policy_id or (
            pending.payload.get("rename", {}).get("enabled")
            and pending.payload["rename"].get("new_name") != target.account
        ):
            raise ValueError("Bu hesap için önceki yenileme isteğinin sonucunu bekleyin.")
        return pending
    payload = {
        "uuid": str(client.pmys_device_id),
        "account": account,
        "policy_id": target.policy_id,
        "requested_by": by,
        "post_auth": {
            "action": policy.post_auth_action if policy else "none",
            "delay_minutes": policy.post_auth_delay_minutes if policy else 0,
        },
        "rename": {"enabled": rename_enabled, "new_name": policy.rename_admin_to if policy else ""},
        "policy": {
            "length": policy.length if policy else 16,
            "use_upper": policy.use_upper if policy else True,
            "use_lower": policy.use_lower if policy else True,
            "use_digits": policy.use_digits if policy else True,
            "use_symbols": policy.use_symbols if policy else True,
            "rotation_days": policy.rotation_days if policy else 30,
            "enforce_max_age": policy.enforce_max_age if policy else True,
        },
    }
    task = enqueue(client, "set_local_admin_password", payload)
    LapsAccessLog.objects.create(
        client=client,
        account_snapshot=target.account,
        action="bulk_rotate" if bulk else "rotate",
        requested_by=by,
        result="pending",
    )
    return task


def accept_secret_result(task, report, success, error=""):
    client = Client.objects.select_for_update().get(pk=task.client_id)
    password = report.get("password")
    account = task.payload["account"]
    rename = task.payload.get("rename", {})
    if rename.get("enabled"):
        account = rename["new_name"]
    if (
        not success
        or not isinstance(password, str)
        or not password
        or report.get("account") != account
    ):
        LapsAccessLog.objects.create(
            client=client,
            action="error",
            account_snapshot=account,
            requested_by=task.payload.get("requested_by", ""),
            result="agent-failed",
        )
        return False
    policy = LapsPolicy.objects.filter(pk=task.payload.get("policy_id")).first()
    secret = (
        LapsSecret.objects.select_for_update().filter(client=client, account_name=account).first()
    )
    if secret:
        if secret.password_encrypted:
            LapsSecretHistory.objects.create(
                client=client,
                account_name=account,
                password_encrypted=secret.password_encrypted,
                version=secret.version,
            )
        secret.version += 1
    else:
        secret = LapsSecret(client=client, account_name=account, version=1)
    secret.password_encrypted = enc(password)
    secret.last_rotated_at = timezone.now()
    rotation_days = task.payload.get("policy", {}).get("rotation_days", 30)
    fallback_expiry = timezone.now() + timedelta(days=rotation_days) if rotation_days > 0 else None
    secret.expires_at = parse_datetime(report.get("expires_at") or "") or fallback_expiry
    secret.policy = policy
    secret.save()
    keep = policy.history_keep if policy else 10
    keep_ids = list(
        LapsSecretHistory.objects.filter(client=client, account_name=account)
        .order_by("-version")
        .values_list("pk", flat=True)[:keep]
    )
    LapsSecretHistory.objects.filter(client=client, account_name=account).exclude(
        pk__in=keep_ids
    ).delete()
    LapsAccessLog.objects.create(
        client=client,
        secret=secret,
        account_snapshot=secret.account_name,
        secret_version=secret.version,
        action="report",
        requested_by=task.payload.get("requested_by", ""),
        result="ok",
    )
    return True


def _get_client_by_key(key):
    if type(key) not in (int, str) or not str(key).strip() or len(str(key)) > 200:
        raise ValueError("Geçerli bir istemci seçin.")
    key = str(key).strip()
    if key.isascii() and key.isdigit() and len(key) <= 19 and int(key) < 2**63:
        client = Client.objects.filter(pk=int(key)).first()
        if client:
            return client
    client = Client.objects.filter(uuid=key).first()
    if client is None:
        matches = list(Client.objects.filter(hostname=key)[:2])
        if len(matches) > 1:
            raise ValueError("Bu adla birden fazla istemci var. İstemci kimliğini kullanın.")
        client = matches[0] if matches else None
    if client is None:
        raise ValueError("İstemci bulunamadı.")
    return client


def get_secret_for_client(client_id, context=None):
    context = context or {}
    client = Client.objects.get(pk=client_id)
    target = rotation_targets([client])[client.pk]
    policy, account, secret = target.policy, target.account, target.secret
    reader_policy = policy or (secret.policy if secret else None)
    if (
        reader_policy
        and reader_policy.readers
        and context.get("actor") not in reader_policy.readers
    ):
        raise PermissionError("Bu hesabın parolasını görüntüleme yetkiniz yok.")
    if secret is None:
        raise ValueError(
            "Ajan tarafından onaylanmış parola yok. Döndürme işlemini başlatıp ajan sonucunu bekleyin."
        )
    from cryptography.fernet import InvalidToken

    try:
        password = dec(secret.password_encrypted)
    except (InvalidToken, ValueError, RuntimeError) as exc:
        raise ValueError(
            "Parola çözülemedi. Sunucudaki şifreleme ayarlarını kontrol edin."
        ) from exc
    LapsAccessLog.objects.create(
        client=client,
        secret=secret,
        account_snapshot=secret.account_name,
        secret_version=secret.version,
        action="view",
        requested_by=context.get("actor", ""),
        reason=context.get("reason", ""),
        ticket=context.get("ticket", ""),
        ip=context.get("ip"),
        user_agent=context.get("ua", ""),
        result="ok",
    )
    return {
        "client_id": client.pk,
        "client_uuid": client.uuid,
        "account": account,
        "password": password,
        "version": secret.version,
        "last_rotated_at": secret.last_rotated_at,
        "expires_at": secret.expires_at,
        "expires_in": int((secret.expires_at - timezone.now()).total_seconds())
        if secret.expires_at
        else None,
        "view_ttl_seconds": reader_policy.view_ttl_seconds if reader_policy else 15,
    }


def get_secret_for_machine_key(key, context=None):
    return get_secret_for_client(_get_client_by_key(key).pk, context)


def rotate_now_for_machine_key(key, by=""):
    client = _get_client_by_key(key)
    task = rotate_now(client.pk, by)
    return {
        "client_id": client.pk,
        "client_uuid": client.uuid,
        "task_id": str(task.pk),
        "status": task.status,
    }


def bulk_rotate_by_keys(keys, by=""):
    errors = []
    for key in keys:
        try:
            device = _get_client_by_key(key)
            rotate_now(device.pk, by, bulk=True)
        except (ValueError, Client.DoesNotExist) as error:
            errors.append({"key": key, "error": str(error)})
    return not errors, errors


def get_history_for_machine_key(key):
    client = _get_client_by_key(key)
    return list(
        LapsSecretHistory.objects.filter(client=client)
        .order_by("-rotated_at", "-version")
        .values("account_name", "version", "rotated_at")
    )
