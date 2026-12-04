import json
from uuid import uuid4

from django.db import connection, transaction
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from client.models import Client, ClientLog
from laps.services import accept_secret_result
from policy.models import Policy, PolicyLog
from user.models import User

from .models import AgentTask
from .tasks import sync_policies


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


def without_secrets(value):
    if isinstance(value, dict):
        return {
            key: without_secrets(item)
            for key, item in value.items()
            if not any(word in key.lower() for word in ("password", "secret", "token"))
        }
    if isinstance(value, list):
        return [without_secrets(item) for item in value]
    return value


@require_POST
def heartbeat(request):
    try:
        payload = json.loads(request.body)
        device_id = payload["device_id"]
        if not isinstance(device_id, str) or not device_id.strip() or len(device_id) > 128:
            raise ValueError
        inventory = payload.get("inventory", {})
        telemetry = payload.get("telemetry", {})
        if not isinstance(inventory, dict) or not isinstance(telemetry, dict):
            raise ValueError
        fields = {}
        for field in ("hostname", "ip_address", "mac_address"):
            if field in inventory:
                value = inventory[field]
                if not isinstance(value, str):
                    raise ValueError
                fields[field] = value.lower()[:200] if field == "mac_address" else value[:200]
        names = None
        if "logged_in_users" in telemetry or "users" in inventory:
            names = telemetry.get("logged_in_users", inventory.get("users"))
            if (
                not isinstance(names, list)
                or len(names) > 512
                or any(not isinstance(name, str) or not 1 <= len(name) <= 150 for name in names)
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
        if created or (names is not None and names != (previous or [])):
            ClientLog.objects.create(
                client=client,
                action="register" if created else "login",
                details={"users": names or [], "previous_users": previous or []},
            )
        sync_policies(client)
    return JsonResponse({"ok": True, "client_id": client.pk})


@require_POST
def result(request):
    try:
        payload = json.loads(request.body)
        device_id = str(payload["device_id"])
        task_id = str(payload["task_id"])
        data = payload.get("result") or {}
        if not isinstance(data, dict):
            raise ValueError("result must be an object")
    except (ValueError, KeyError, TypeError):
        return JsonResponse({"detail": "Invalid task result"}, status=400)
    with transaction.atomic():
        query = (
            AgentTask.objects.select_for_update()
            .select_related("client")
            .filter(client__pmys_device_id=device_id)
        )
        task = query.filter(control_id=task_id).first()
        if task is None and data.get("pmys_task_id"):
            try:
                task = query.filter(pk=data["pmys_task_id"], control_id__isnull=True).first()
            except (ValueError, TypeError):
                task = None
            if task:
                task.control_id = task_id
        if task is None:
            return JsonResponse({"detail": "Unknown task for this device"}, status=404)
        if task.completed_at:
            return JsonResponse({"ok": True, "duplicate": True})
        if payload.get("action") != task.action:
            return JsonResponse({"detail": "Task action mismatch"}, status=409)
        success = (
            bool(payload.get("success")) and data.get("success", data.get("ok", True)) is not False
        )
        if task.action == "set_local_admin_password":
            success = accept_secret_result(task, data, success, payload.get("error") or "")
        if task.action == "apply_policies":
            entries = data.get("results", [])
            for entry in entries:
                PolicyLog.objects.create(
                    action="policy_applied" if entry.get("success") else "policy_failed",
                    details={
                        **without_secrets(entry),
                        "client_uuid": task.client.uuid,
                        "task_id": task_id,
                    },
                )
            if not entries and not success:
                PolicyLog.objects.create(
                    action="policy_failed",
                    details={
                        "client_uuid": task.client.uuid,
                        "task_id": task_id,
                        "message": payload.get("error") or "Task failed",
                    },
                )
        task.status = "completed" if success else "failed"
        task.completed_at = timezone.now()
        task.error = (payload.get("error") or "")[:500]
        task.result = without_secrets(data)
        task.save()
    return JsonResponse({"ok": True})
