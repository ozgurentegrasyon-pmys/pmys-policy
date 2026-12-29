import uuid

from django.db import models


class AgentTask(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client = models.ForeignKey("client.Client", on_delete=models.CASCADE)
    control_id = models.CharField(max_length=128, unique=True, null=True, blank=True)
    action = models.CharField(max_length=80)
    payload = models.JSONField(default=dict)
    fingerprint = models.CharField(max_length=64, blank=True)
    status = models.CharField(max_length=20, default="pending")
    attempts = models.PositiveIntegerField(default=0)
    error = models.TextField(blank=True)
    result = models.JSONField(default=dict)
    result_digest = models.CharField(max_length=64, null=True, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)
    submitted_at = models.DateTimeField(null=True)
    completed_at = models.DateTimeField(null=True)

    class Meta:
        ordering = ["-created_at"]


class SeedRun(models.Model):
    name = models.CharField(max_length=100, unique=True)
    completed_at = models.DateTimeField(auto_now_add=True)
