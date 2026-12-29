import hashlib
import json

import requests
from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils import timezone

from client.models import Client, ClientLog
from policy.capabilities import SUPPORTED
from policy.parameters import assignment_warning
from policy.targets import effective_policies, with_target_policies

from .models import AgentTask


def valid_identifier(value):
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 128
        and value.isprintable()
        and value.strip() == value
    )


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


def _submit_task(task):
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
    data = response.json()
    if not isinstance(data, dict) or not valid_identifier(data.get("id")):
        raise ValueError("Görev numarası alınamadı.")
    return data["id"]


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

            groups = task.payload.get("policies", {})
            if any(
                item.get("policy_type__name") not in SUPPORTED
                or assignment_warning(item.get("parameters", {}), item.get("policy_type__name"))
                for items in groups.values()
                for item in items
            ):
                task.status = "failed"
                task.error = "Önceki görev desteklenmeyen politika içeriyor. Geçerli atamalar yeniden değerlendirildi."
                task.completed_at = timezone.now()
                task.save(update_fields=["status", "error", "completed_at"])
                ClientLog.objects.create(
                    client=task.client, action="policy_failed", details={"message": task.error}
                )
                transaction.on_commit(lambda: sync_policies(task.client))
                return task
        task.attempts += 1
        try:
            task.control_id = _submit_task(task)
            task.status = "queued"
            task.submitted_at = timezone.now()
            task.error = ""
        except (requests.RequestException, ValueError, KeyError) as error:
            task.error = str(error)[:500]
        try:
            with transaction.atomic():
                task.save()
        except IntegrityError:
            if (
                not task.control_id
                or not AgentTask.objects.filter(control_id=task.control_id)
                .exclude(pk=task.pk)
                .exists()
            ):
                raise
            task.status = "pending"
            task.control_id = None
            task.submitted_at = None
            task.error = "Görev numarası başka bir kayıtla eşleşti."
            task.save()
        return task


def _policy_entry(policy, source, username=None):
    return {
        "id": policy.pk,
        "policy_type__name": policy.policy_type.name,
        "parameters": policy.parameters,
        "username": username,
        "source": source,
    }


def desired_policies(client, excluded=None):
    supported = (
        set(client.supported_policy_types) if client.supported_policy_types is not None else None
    )

    def eligible(policy):
        kind = policy.policy_type.name
        if (
            kind in SUPPORTED
            and (supported is None or kind in supported)
            and not assignment_warning(policy.parameters, kind)
        ):
            return True
        if excluded is not None:
            excluded.add(policy.pk)
        return False

    sessions = client.users_logged_in.filter(is_active=True)
    if client.reported_usernames is not None:
        sessions = sessions.filter(username__in=client.reported_usernames)
    user_policies = [
        _policy_entry(policy, "user", user.username)
        for user in with_target_policies(sessions.order_by("pk"))
        for policy in effective_policies(user)
        if eligible(policy)
    ]
    machine_policies = [
        _policy_entry(policy, "client")
        for policy in client.policies.select_related("policy_type").order_by("pk")
        if eligible(policy)
    ]
    return {
        "client_uuid": str(client.pmys_device_id),
        "policies": {"user": user_policies, "client": machine_policies},
    }


def sync_policies(client, *, retry_id=None):
    if not client.pmys_device_id:
        return
    with transaction.atomic():
        client = type(client).objects.select_for_update().get(pk=client.pk)
        excluded = set()
        payload = desired_policies(client, excluded)
        excluded_ids = sorted(excluded)
        if client.excluded_policy_ids != excluded_ids:
            client.excluded_policy_ids = excluded_ids
            client.save(update_fields=["excluded_policy_ids"])
        fingerprint = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        previous = (
            AgentTask.objects.filter(client=client, action="apply_policies")
            .order_by("-created_at", "-pk")
            .first()
        )
        if retry_id is not None:
            if not previous or str(previous.pk) != retry_id or previous.status != "failed":
                return None
            if previous.fingerprint != fingerprint:
                return None
        elif previous and previous.fingerprint == fingerprint:
            return previous
        if not previous and not any(payload["policies"].values()):
            return
        return enqueue(client, "apply_policies", payload, fingerprint)
