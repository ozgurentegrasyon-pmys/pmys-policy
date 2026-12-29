import json
import re
from uuid import UUID, uuid4

from django.conf import settings
from django.db import connection, transaction
from django.http import JsonResponse
from django.utils import timezone
from django.utils.crypto import constant_time_compare, salted_hmac
from django.views.decorators.http import require_GET, require_POST

from client.models import Client, ClientLog
from laps.services import accept_secret_result
from policy.models import Policy, PolicyLog
from user.models import User
from utils.logs import without_secrets

from .models import AgentTask
from .tasks import sync_policies, valid_identifier


def health(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
        return JsonResponse({"ok": True, "module": "policy"})
    except Exception:
        return JsonResponse({"ok": False, "module": "policy"}, status=503)


@require_GET
def summary(request):
    return JsonResponse(
        {
            "clients": Client.objects.count(),
            "active_clients": Client.objects.filter(is_active=True).count(),
            "users": User.objects.count(),
            "active_users": User.objects.filter(is_active=True).count(),
            "policies": Policy.objects.count(),
        }
    )


@require_POST
def heartbeat(request):
    try:
        payload = json.loads(request.body)
        device_id = payload["device_id"]
        if not valid_identifier(device_id):
            raise ValueError
        inventory = payload.get("inventory", {})
        telemetry = payload.get("telemetry", {})
        if not isinstance(inventory, dict) or not isinstance(telemetry, dict):
            raise ValueError
        fields = {}
        for field in ("hostname", "ip_address", "mac_address"):
            if field in inventory:
                value = inventory[field]
                if not isinstance(value, str) or not value.isprintable():
                    raise ValueError
                fields[field] = value.lower()[:200] if field == "mac_address" else value[:200]
        if "supported_policy_types" in telemetry:
            supported = telemetry["supported_policy_types"]
            if (
                not isinstance(supported, list)
                or len(supported) > 512
                or any(
                    not isinstance(kind, str)
                    or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,99}", kind)
                    for kind in supported
                )
            ):
                raise ValueError
            fields["supported_policy_types"] = sorted(set(supported))
        names = None
        if "logged_in_users" in telemetry or "users" in inventory:
            names = telemetry.get("logged_in_users", inventory.get("users"))
            if (
                not isinstance(names, list)
                or len(names) > 512
                or any(
                    not isinstance(name, str)
                    or not 1 <= len(name) <= 150
                    or not name.isprintable()
                    or name != name.strip()
                    for name in names
                )
            ):
                raise ValueError
            names = sorted(set(names))
    except (ValueError, KeyError, TypeError):
        return JsonResponse({"detail": "device_id and valid JSON required"}, status=400)
    with transaction.atomic():

        def local_uuid():
            return str(uuid4()) if Client.objects.filter(uuid=device_id).exists() else device_id

        client, created = Client.objects.select_for_update().get_or_create(
            pmys_device_id=device_id, defaults={"uuid": local_uuid}
        )
        for field, value in fields.items():
            setattr(client, field, value)
        client.last_seen = timezone.now()
        client.is_active = True
        previous = client.reported_usernames
        if names is not None:
            client.reported_usernames = names
        client.save()
        if names is not None:
            client.users_logged_in.set(User.objects.filter(username__in=names))
        details = {"users": names or [], "previous_users": previous or []}
        if created:
            ClientLog.objects.create(client=client, action="register", details=details)
        elif names is not None:
            before, after = set(previous or []), set(names)
            for action, changed, label in (
                ("logout", before - after, "Oturum kapatıldı"),
                ("login", after - before, "Oturum açıldı"),
            ):
                if changed:
                    message = f"{label}: {', '.join(sorted(changed))}"
                    ClientLog.objects.create(
                        client=client, action=action, details={**details, "message": message}
                    )
        sync_policies(client)
    return JsonResponse({"ok": True, "client_id": client.pk})


def policy_results(task, task_id, entries, success, error):
    groups = task.payload.get("policies")
    wanted = set()
    if isinstance(groups, dict):
        for source in ("user", "client"):
            for item in groups.get(source, []):
                wanted.add(
                    (source, item.get("id"), item.get("username"), item.get("policy_type__name"))
                )
    if success:
        reported = {
            (
                row.get("source") or ("user" if row.get("username") else "client"),
                row.get("policy_id"),
                row.get("username"),
                row.get("policy_type"),
            )
            for row in entries
        }
        missing = wanted - reported
        if missing:
            entries = entries + [
                {
                    "source": source,
                    "policy_id": pk,
                    "username": username,
                    "policy_type": kind,
                    "success": False,
                    "message": "Ajan bu politika için sonuç bildirmedi.",
                }
                for source, pk, username, kind in sorted(missing, key=str)
            ]
            success = False
    ids = {
        row["policy_id"]
        for row in entries
        if type(row.get("policy_id")) is int and 0 < row["policy_id"] < 2**63
    }
    names = dict(Policy.objects.filter(pk__in=ids).values_list("pk", "name"))
    result_rows = []
    device = {"client_uuid": task.client.uuid, "hostname": task.client.hostname, "task_id": task_id}
    for entry in entries:
        source = entry.get("source") or ("user" if entry.get("username") else "client")
        key = (source, entry.get("policy_id"), entry.get("username"), entry.get("policy_type"))
        reverting = isinstance(groups, dict) and key[1] is not None and key not in wanted
        if reverting:
            action = "policy_reverted" if entry["success"] else "policy_revert_failed"
        else:
            action = "policy_applied" if entry["success"] else "policy_failed"
        details = {**without_secrets(entry), **device, "source": source}
        if entry.get("policy_id") in names:
            details["policy_name"] = names[entry["policy_id"]]
        result_rows.append(PolicyLog(action=action, details=details))
    if not success and (not entries or all(entry["success"] for entry in entries)):
        result_rows.append(
            PolicyLog(
                action="policy_failed",
                details={
                    **device,
                    "source": "client",
                    "message": error or "Ajan görevi tamamlayamadı.",
                },
            )
        )
    PolicyLog.objects.bulk_create(result_rows)
    return success


def receipt_digest(content, key):
    return salted_hmac(
        "integration.task-result", content, secret=key, algorithm="sha256"
    ).hexdigest()


@require_POST
def result(request):
    try:
        payload = json.loads(request.body)
        device_id = payload["device_id"]
        task_id = payload["task_id"]
        if not valid_identifier(device_id) or not valid_identifier(task_id):
            raise ValueError
        data = payload.get("result")
        if data is None:
            data = {}
        if not isinstance(data, dict) or not isinstance(payload.get("success"), bool):
            raise ValueError("Invalid result")
        if any(key in data and type(data[key]) is not bool for key in ("success", "ok")):
            raise ValueError
        cancelled = data.get("cancelled", False)
        if type(cancelled) is not bool or (cancelled and payload["success"]):
            raise ValueError
        if data.get("success", payload["success"]) is not payload["success"]:
            raise ValueError
        if "status" in payload:
            state = payload["status"]
            if (
                state not in ("succeeded", "failed", "cancelled")
                or (state == "succeeded") != payload["success"]
            ):
                raise ValueError
        local_id = data.get("pmys_task_id")
        if local_id is not None:
            if not isinstance(local_id, str):
                raise ValueError
            local_id = UUID(local_id)
        if payload.get("error") is not None and not isinstance(payload["error"], str):
            raise ValueError("Invalid error")
        status = payload.get("status") or (
            "succeeded" if payload["success"] else "cancelled" if cancelled else "failed"
        )
        content = json.dumps(
            [device_id, task_id, payload.get("action"), status, payload.get("error") or "", data],
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (ValueError, KeyError, TypeError):
        return JsonResponse({"detail": "Invalid task result"}, status=400)
    with transaction.atomic():
        query = (
            AgentTask.objects.select_for_update()
            .select_related("client")
            .filter(client__pmys_device_id=device_id)
        )
        task = query.filter(control_id=task_id).first()
        if task is None and local_id:
            task = query.filter(pk=local_id, control_id__isnull=True).first()
            if task:
                if AgentTask.objects.filter(control_id=task_id).exists():
                    return JsonResponse({"detail": "Görev numarası uyuşmuyor."}, status=409)
                task.control_id = task_id
        if task is None:
            return JsonResponse({"detail": "Unknown task for this device"}, status=404)
        if local_id and task.pk != local_id:
            return JsonResponse({"detail": "Görev numarası uyuşmuyor."}, status=409)
        if payload.get("action") != task.action:
            return JsonResponse({"detail": "Görev işlemi uyuşmuyor."}, status=409)
        if task.completed_at:
            if task.result_digest is not None and not any(
                constant_time_compare(task.result_digest, receipt_digest(content, key))
                for key in (settings.SECRET_KEY, *settings.SECRET_KEY_FALLBACKS)
            ):
                return JsonResponse(
                    {"detail": "Bu görev için farklı bir sonuç kaydedilmiş."}, status=409
                )
            return JsonResponse({"ok": True, "duplicate": True})
        success = payload["success"] and data.get("success", True) and data.get("ok", True)
        if task.action == "set_local_admin_password":
            success = accept_secret_result(task, data, success, payload.get("error") or "")
        if task.action == "apply_policies":
            entries = data.get("results", [])
            if not isinstance(entries, list) or any(
                not isinstance(entry, dict)
                or type(entry.get("success")) is not bool
                or entry.get("source") not in (None, "client", "user")
                or (
                    entry.get("policy_id") is not None
                    and (type(entry["policy_id"]) is not int or not 0 < entry["policy_id"] < 2**63)
                )
                or any(
                    entry.get(key) is not None and not isinstance(entry[key], str)
                    for key in ("username", "policy_type", "message")
                )
                for entry in entries
            ):
                return JsonResponse({"detail": "Geçersiz politika sonucu."}, status=400)
            success = success and all(entry["success"] for entry in entries)
            success = policy_results(task, task_id, entries, success, payload.get("error"))
        task.status = "completed" if success else "failed"
        task.completed_at = timezone.now()
        task.error = (payload.get("error") or "")[:500]
        task.result = without_secrets(data)
        task.result_digest = receipt_digest(content, settings.SECRET_KEY)
        task.save()
    return JsonResponse({"ok": True})
