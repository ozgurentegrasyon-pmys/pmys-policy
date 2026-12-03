import json

from django.db import connection, transaction
from django.db.models import Q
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
        device_id = str(payload["device_id"])
        inventory = payload.get("inventory") or {}
        telemetry = payload.get("telemetry") or {}
    except (ValueError, KeyError, TypeError):
        return JsonResponse({"detail": "device_id and valid JSON required"}, status=400)
    with transaction.atomic():
        mac_address = inventory.get("mac_address", "").lower()[:200]
        client = Client.objects.select_for_update().filter(pmys_device_id=device_id).first()
        created = False
        if client is None:
            identity = Q(uuid=device_id)
            if mac_address:
                identity |= Q(mac_address__iexact=mac_address)
            candidates = list(
                Client.objects.select_for_update()
                .filter(identity)
                .filter(Q(pmys_device_id__isnull=True) | Q(pmys_device_id=""))[:2]
            )
            if len(candidates) == 1:
                client = candidates[0]
                client.pmys_device_id = device_id
            else:
                client, created = Client.objects.get_or_create(
                    pmys_device_id=device_id, defaults={"uuid": device_id}
                )
        client.hostname = inventory.get("hostname", "")[:200]
        client.ip_address = inventory.get("ip_address", "")[:200]
        client.mac_address = mac_address
        client.last_seen = timezone.now()
        client.is_active = True
        client.save()
        usernames = telemetry.get("logged_in_users", [])
        users = []
        for username in sorted(set(name for name in usernames if isinstance(name, str) and name)):
            user, _ = User.objects.get_or_create(username=username[:150])
            users.append(user)
        previous = set(client.users_logged_in.values_list("username", flat=True))
        current = {user.username for user in users}
        client.users_logged_in.set(users)
        if created or previous != current:
            ClientLog.objects.create(
                client=client,
                action="register" if created else "login",
                details={"users": sorted(current), "previous_users": sorted(previous)},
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
