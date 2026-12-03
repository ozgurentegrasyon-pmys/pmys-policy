import django.db.models.deletion
import laps.models
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = [("client", "0002_client_group_dn_client_last_seen_and_more")]
    operations = [
        migrations.CreateModel(
            name="LapsPolicy",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("name", models.CharField(max_length=120, unique=True)),
                ("description", models.TextField(blank=True)),
                ("account_name", models.CharField(default="Administrator", max_length=120)),
                ("length", models.PositiveIntegerField(default=16)),
                ("use_upper", models.BooleanField(default=True)),
                ("use_lower", models.BooleanField(default=True)),
                ("use_digits", models.BooleanField(default=True)),
                ("use_symbols", models.BooleanField(default=True)),
                ("rotation_days", models.PositiveIntegerField(default=30)),
                ("view_ttl_seconds", models.PositiveIntegerField(default=15)),
                ("history_keep", models.PositiveIntegerField(default=10)),
                (
                    "backup_directory",
                    models.CharField(
                        choices=[("db", "Server DB"), ("none", "Disabled")],
                        default="db",
                        max_length=10,
                    ),
                ),
                (
                    "post_auth_action",
                    models.CharField(
                        choices=[
                            ("none", "None"),
                            ("reset", "ResetPassword"),
                            ("logoff", "Logoff"),
                            ("reboot", "Reboot"),
                            ("shutdown", "Shutdown"),
                        ],
                        default="none",
                        max_length=12,
                    ),
                ),
                ("post_auth_delay_minutes", models.PositiveIntegerField(default=0)),
                ("enforce_max_age", models.BooleanField(default=True)),
                ("rotate_on_unlock", models.BooleanField(default=False)),
                ("allow_plaintext_backup", models.BooleanField(default=False)),
                ("rename_admin", models.BooleanField(default=False)),
                ("rename_admin_to", models.CharField(blank=True, default="", max_length=120)),
                ("readers", models.JSONField(blank=True, default=list)),
                ("disabled", models.BooleanField(default=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={"ordering": ["name"]},
        ),
        migrations.CreateModel(
            name="LapsAccessGrant",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "token",
                    models.CharField(
                        default=laps.models.LapsAccessGrant.generate_token,
                        max_length=64,
                        unique=True,
                    ),
                ),
                ("actor", models.CharField(blank=True, default="", max_length=120)),
                ("reason", models.TextField(blank=True, default="")),
                ("ticket", models.CharField(blank=True, default="", max_length=120)),
                ("ip", models.GenericIPAddressField(blank=True, null=True)),
                ("user_agent", models.TextField(blank=True, default="")),
                ("expires_at", models.DateTimeField()),
                ("used_at", models.DateTimeField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="laps_grants",
                        to="client.client",
                    ),
                ),
            ],
        ),
        migrations.CreateModel(
            name="LapsSecret",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("account_name", models.CharField(default="Administrator", max_length=120)),
                ("password_encrypted", models.TextField(blank=True, default="")),
                ("version", models.PositiveIntegerField(default=1)),
                ("last_rotated_at", models.DateTimeField(blank=True, null=True)),
                ("expires_at", models.DateTimeField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="laps_secrets",
                        to="client.client",
                    ),
                ),
                (
                    "policy",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="secrets",
                        to="laps.lapspolicy",
                    ),
                ),
            ],
            options={"unique_together": {("client", "account_name")}},
        ),
        migrations.CreateModel(
            name="LapsSecretHistory",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                ("account_name", models.CharField(default="Administrator", max_length=120)),
                ("password_encrypted", models.TextField(blank=True, default="")),
                ("version", models.PositiveIntegerField(default=1)),
                ("rotated_at", models.DateTimeField(auto_now_add=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="laps_secret_history",
                        to="client.client",
                    ),
                ),
            ],
        ),
        migrations.CreateModel(
            name="LapsAssignment",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "target_type",
                    models.CharField(
                        choices=[("client", "Client"), ("group", "Group"), ("org", "Organization")],
                        max_length=10,
                    ),
                ),
                ("target_id", models.CharField(max_length=128)),
                ("account_name_override", models.CharField(blank=True, default="", max_length=120)),
                ("enabled", models.BooleanField(default=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "policy",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="assignments",
                        to="laps.lapspolicy",
                    ),
                ),
            ],
            options={
                "indexes": [
                    models.Index(
                        fields=["target_type", "target_id"], name="laps_lapsas_target__7669a5_idx"
                    )
                ],
                "unique_together": {
                    ("target_type", "target_id", "policy", "account_name_override")
                },
            },
        ),
        migrations.CreateModel(
            name="LapsAccessLog",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True, primary_key=True, serialize=False, verbose_name="ID"
                    ),
                ),
                (
                    "action",
                    models.CharField(
                        choices=[
                            ("rotate", "rotate"),
                            ("view", "view"),
                            ("report", "report"),
                            ("bulk_rotate", "bulk_rotate"),
                            ("error", "error"),
                        ],
                        max_length=32,
                    ),
                ),
                ("requested_by", models.CharField(blank=True, default="", max_length=120)),
                ("result", models.CharField(blank=True, default="", max_length=200)),
                ("reason", models.TextField(blank=True, default="")),
                ("ticket", models.CharField(blank=True, default="", max_length=120)),
                ("ip", models.GenericIPAddressField(blank=True, null=True)),
                ("user_agent", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "client",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="laps_logs",
                        to="client.client",
                    ),
                ),
                (
                    "secret",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="access_logs",
                        to="laps.lapssecret",
                    ),
                ),
            ],
            options={
                "indexes": [
                    models.Index(
                        fields=["client", "created_at"], name="laps_lapsac_client__1bddf3_idx"
                    ),
                    models.Index(
                        fields=["action", "created_at"], name="laps_lapsac_action_2e6b00_idx"
                    ),
                ]
            },
        ),
    ]
