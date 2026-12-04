import hashlib
import json

import requests
from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from client.models import ClientLog
from policy.capabilities import SUPPORTED

from client.models import Client
from policy.targets import effective_policies, with_target_policies

from .models import AgentTask


def enqueue(client, action, payload, fingerprint=""):
    if not client.pmys_device_id:
        raise ValueError("İstemci önce PMYS birleşik ajanına kaydolmalıdır.")
    task = AgentTask.objects.create(
        client=client, action=action, payload=payload, fingerprint=fingerprint
    )
    task.payload = {**payload, "pmys_task_id": str(task.pk)}
    task.save(update_fields=["payload"])
    transaction.on_commit(lambda: dispatch(task.pk))
    return task


def dispatch(task_id):
    with transaction.atomic():
        metadata = AgentTask.objects.only("client_id", "action").get(pk=task_id)
        if metadata.action == "apply_policies":
            Client.objects.select_for_update().get(pk=metadata.client_id)
        task = AgentTask.objects.select_for_update().select_related("client").get(pk=task_id)
        if task.status != "pending":
            return task
        if task.action == "apply_policies":
            newer = AgentTask.objects.filter(client_id=task.client_id, action=task.action).filter(
                Q(created_at__gt=task.created_at) | Q(created_at=task.created_at, pk__gt=task.pk)
            )
            if newer.exists():
                task.status = "superseded"
                task.completed_at = timezone.now()
                task.save(update_fields=["status", "completed_at"])
                return task
        if task.action == "apply_policies":
            groups = task.payload.get("policies", {})
            if any(item.get("policy_type__name") not in SUPPORTED for items in groups.values() for item in items):
                task.status = "failed"
                task.error = "Önceki görev desteklenmeyen politika içeriyor. Geçerli atamalar yeniden değerlendirildi."
                task.completed_at = timezone.now()
                task.save(update_fields=["status", "error", "completed_at"])
                ClientLog.objects.create(client=task.client, action="policy_failed", details={"message": task.error})
                transaction.on_commit(lambda: sync_policies(task.client))
                return task
        task.attempts += 1
        try:
            response = requests.post(
                settings.PMYS_CONTROL_URL.rstrip("/") + "/internal/tasks",
                headers={
                    "X-PMYS-Internal": settings.PMYS_INTERNAL_TOKEN,
                    "Idempotency-Key": str(task.id),
                },
                json={
                    "device_id": str(task.client.pmys_device_id),
                    "module": "policy",
                    "action": task.action,
                    "payload": task.payload,
                },
                timeout=15,
            )
            response.raise_for_status()
            task.control_id = str(response.json()["id"])
            task.status = "queued"
            task.submitted_at = timezone.now()
            task.error = ""
        except (requests.RequestException, ValueError, KeyError) as error:
            task.error = str(error)[:500]
        task.save()
        return task


def desired_policies(client):
    user_policies = []
    sessions = client.users_logged_in.filter(is_active=True)
    if client.reported_usernames is not None:
        sessions = sessions.filter(username__in=client.reported_usernames)
    for user in with_target_policies(sessions.order_by("pk")):
        for policy in effective_policies(user):
            if policy.policy_type.name not in SUPPORTED:
                continue
            user_policies.append(
                {
                    "id": policy.pk,
                    "policy_type__name": policy.policy_type.name,
                    "parameters": policy.parameters,
                    "username": user.username,
                    "source": "user",
                }
            )
    machine_policies = [
        {
            "id": policy.pk,
            "policy_type__name": policy.policy_type.name,
            "parameters": policy.parameters,
            "username": None,
            "source": "client",
        }
        for policy in client.policies.filter(policy_type__name__in=SUPPORTED).select_related("policy_type").order_by("pk")
    ]
    return {
        "client_uuid": str(client.pmys_device_id),
        "policies": {"user": user_policies, "client": machine_policies},
    }


def sync_policies(client):
    if not client.pmys_device_id:
        return
    with transaction.atomic():
        client = type(client).objects.select_for_update().get(pk=client.pk)
        payload = desired_policies(client)
        fingerprint = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        previous = AgentTask.objects.filter(client=client, action="apply_policies").first()
        if previous and previous.fingerprint == fingerprint:
            return previous
        if not previous and not any(payload["policies"].values()):
            return
        return enqueue(client, "apply_policies", payload, fingerprint)
