from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0005_client_reported_usernames")]
    operations = [
        migrations.AddField(
            model_name="client",
            name="supported_policy_types",
            field=models.JSONField(blank=True, editable=False, null=True),
        ),
        migrations.AddField(
            model_name="client",
            name="excluded_policy_ids",
            field=models.JSONField(blank=True, default=list, editable=False, null=True),
        ),
    ]
