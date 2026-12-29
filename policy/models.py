from django.db import models


class PolicyType(models.Model):
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True)
    parameters = models.JSONField(blank=True, default=dict)
    is_cis = models.BooleanField(default=False, verbose_name="CIS Tipi mi?")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class Policy(models.Model):
    name = models.CharField(max_length=255, unique=True)
    description = models.TextField(blank=True)
    target_groups = models.ManyToManyField("user.Group", related_name="policies", blank=True)
    target_organizations = models.ManyToManyField(
        "user.Organization", related_name="policies", blank=True
    )
    policy_type = models.ForeignKey(PolicyType, related_name="policies", on_delete=models.CASCADE)
    parameters = models.JSONField(blank=True, default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class PolicyAssignment(models.Model):
    scope = models.CharField(max_length=16, default="users")
    target_id = models.BigIntegerField(null=True)
    target_name = models.CharField(max_length=255, blank=True)
    action = models.CharField(max_length=32, default="policy_assigned")
    policy_name = models.CharField(max_length=255, blank=True)
    policy_type_name = models.CharField(max_length=100, blank=True)
    policy = models.ForeignKey(
        Policy, related_name="assignments", on_delete=models.SET_NULL, null=True, blank=True
    )
    assigned_to = models.ForeignKey(
        "user.User",
        related_name="policy_assignments",
        on_delete=models.SET_NULL,
        blank=True,
        null=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.policy_name or self.policy} · {self.target_name or self.assigned_to} · {self.created_at}"


class PolicyLog(models.Model):
    action = models.CharField(max_length=50)
    timestamp = models.DateTimeField(auto_now_add=True)
    details = models.JSONField(blank=True, default=dict)

    def __str__(self):
        return f"{self.action} at {self.timestamp}"
