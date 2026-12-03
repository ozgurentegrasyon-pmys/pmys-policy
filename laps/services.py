from datetime import timedelta

from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from client.models import Client
from integration.models import AgentTask
from integration.tasks import enqueue

from .models import LapsAccessLog, LapsAssignment, LapsPolicy, LapsSecret, LapsSecretHistory
from .utils import dec, enc


def resolve_assignment(client):
    for target_type, target_id in [
        ("client", client.uuid),
        ("group", client.group_dn),
        ("org", client.organization_dn),
    ]:
        if target_id:
            assignment = (
                LapsAssignment.objects.select_related("policy")
                .filter(
                    enabled=True,
                    target_type=target_type,
                    target_id=target_id,
                    policy__disabled=False,
                )
                .order_by("-id")
                .first()
            )
            if assignment:
                return assignment
    return None


def resolve_policy_for_client(client):
    assignment = resolve_assignment(client)
    return (
        assignment.policy
        if assignment
        else LapsPolicy.objects.filter(disabled=False).order_by("-id").first()
    )


def resolve_policy_and_account_for_client(client):
    assignment = resolve_assignment(client)
    if assignment:
        return assignment.policy, assignment.account_name_override or assignment.policy.account_name
    policy = resolve_policy_for_client(client)
    return policy, policy.account_name if policy else "Administrator"


def safe_account_for(client):
    return resolve_policy_and_account_for_client(client)[1]


@transaction.atomic
def rotate_now(client_id, by=""):
    client = Client.objects.select_for_update().get(pk=client_id)
    policy, account = resolve_policy_and_account_for_client(client)
    rename_enabled = bool(policy and policy.rename_admin and policy.rename_admin_to)
    if (
        rename_enabled
        and LapsSecret.objects.filter(client=client, account_name=policy.rename_admin_to).exists()
    ):
        account = policy.rename_admin_to
        rename_enabled = False
    pending = AgentTask.objects.filter(
        client=client,
        action="set_local_admin_password",
        completed_at__isnull=True,
        payload__account=account,
    ).first()
    if pending:
        return pending
    payload = {
        "uuid": str(client.pmys_device_id),
        "account": account,
        "policy_id": policy.pk if policy else None,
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
    LapsAccessLog.objects.create(client=client, action="rotate", requested_by=by, result="pending")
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
        action="report",
        requested_by=task.payload.get("requested_by", ""),
        result="ok",
    )
    return True


def _get_client_by_key(key):
    if str(key).isdigit():
        client = Client.objects.filter(pk=int(key)).first()
        if client:
            return client
    client = Client.objects.filter(uuid=key).first() or Client.objects.filter(hostname=key).first()
    if client is None:
        raise ValueError("İstemci bulunamadı.")
    return client


def get_secret_for_client(client_id, context=None):
    context = context or {}
    client = Client.objects.get(pk=client_id)
    policy, account = resolve_policy_and_account_for_client(client)
    if policy and policy.rename_admin and policy.rename_admin_to:
        account = policy.rename_admin_to
    if policy and policy.readers and context.get("actor") not in policy.readers:
        raise PermissionError("Bu hesabın parolasını görüntüleme yetkiniz yok.")
    secret = LapsSecret.objects.filter(client=client, account_name=account).first()
    if secret is None or not secret.password_encrypted:
        raise ValueError(
            "Ajan tarafından onaylanmış parola yok. Döndürme işlemini başlatıp ajan sonucunu bekleyin."
        )
    LapsAccessLog.objects.create(
        client=client,
        secret=secret,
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
        "password": dec(secret.password_encrypted),
        "version": secret.version,
        "last_rotated_at": secret.last_rotated_at,
        "expires_at": secret.expires_at,
        "expires_in": int((secret.expires_at - timezone.now()).total_seconds())
        if secret.expires_at
        else None,
        "view_ttl_seconds": policy.view_ttl_seconds if policy else 15,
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
            rotate_now_for_machine_key(key, by)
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
