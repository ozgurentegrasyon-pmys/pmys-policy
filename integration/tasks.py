import hashlib
import json

import requests
from django.conf import settings
from django.db import transaction
from django.utils import timezone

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
        task = AgentTask.objects.select_for_update().select_related("client").get(pk=task_id)
        if task.status != "pending":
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
    for user in (
        client.users_logged_in.filter(is_active=True)
        .order_by("pk")
        .prefetch_related("policies__policy_type")
    ):
        for policy in user.policies.order_by("pk"):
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
        for policy in client.policies.select_related("policy_type").order_by("pk")
    ]
    return {
        "client_uuid": str(client.pmys_device_id),
        "policies": {"user": user_policies, "client": machine_policies},
    }


def sync_policies(client):
    if not client.pmys_device_id:
        return
    payload = desired_policies(client)
    fingerprint = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    with transaction.atomic():
        type(client).objects.select_for_update().get(pk=client.pk)
        previous = AgentTask.objects.filter(client=client, action="apply_policies").first()
        if previous and previous.fingerprint == fingerprint:
            return previous
        if not previous and not any(payload["policies"].values()):
            return
        return enqueue(client, "apply_policies", payload, fingerprint)
