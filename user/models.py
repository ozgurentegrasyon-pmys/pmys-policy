from django.db import models
from policy import models as policy_models


class User(models.Model):
    username = models.CharField(max_length=150, unique=True)
    organization = models.ForeignKey(
        "Organization", related_name="users", on_delete=models.SET_NULL, null=True, blank=True
    )
    email = models.EmailField(blank=True)
    first_name = models.CharField(max_length=150, blank=True)
    last_name = models.CharField(max_length=150, blank=True)
    policies = models.ManyToManyField(policy_models.Policy, related_name="users", blank=True)
    last_login = models.DateTimeField(null=True, blank=True)
    is_active = models.BooleanField(default=True)
    date_joined = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.username


class Group(models.Model):
    name = models.CharField(max_length=150)
    directory_source = models.CharField(max_length=64, blank=True, default="", editable=False)
    directory_key = models.CharField(max_length=512, blank=True, default="", editable=False)
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    users = models.ManyToManyField(User, related_name="groups", blank=True)
    organization = models.ForeignKey(
        "Organization", related_name="groups", on_delete=models.CASCADE, null=True, blank=True
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["name"],
                condition=models.Q(directory_source=""),
                name="unique_local_group_name",
            ),
            models.UniqueConstraint(
                fields=["directory_source", "directory_key"],
                condition=~models.Q(directory_source=""),
                name="unique_directory_group",
            ),
        ]

    def __str__(self):
        return self.name


class Organization(models.Model):
    name = models.CharField(max_length=255)
    directory_source = models.CharField(max_length=64, blank=True, default="", editable=False)
    directory_key = models.CharField(max_length=512, blank=True, default="", editable=False)
    description = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["name"],
                condition=models.Q(directory_source=""),
                name="unique_local_organization_name",
            ),
            models.UniqueConstraint(
                fields=["directory_source", "directory_key"],
                condition=~models.Q(directory_source=""),
                name="unique_directory_organization",
            ),
        ]

    def __str__(self):
        return self.name
