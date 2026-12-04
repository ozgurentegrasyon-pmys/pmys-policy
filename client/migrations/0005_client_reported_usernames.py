from django.db import migrations, models


def existing_sessions(apps, schema_editor):
    clients = apps.get_model("client", "Client").objects.using(
        schema_editor.connection.alias
    )
    for client in (
        clients.filter(users_logged_in__isnull=False)
        .distinct()
        .prefetch_related("users_logged_in")
        .iterator(chunk_size=200)
    ):
        usernames = sorted(user.username for user in client.users_logged_in.all())
        clients.filter(pk=client.pk).update(reported_usernames=usernames)


class Migration(migrations.Migration):
    dependencies = [("client", "0004_client_pmys_device_id")]
    operations = [
        migrations.AddField(
            model_name="client",
            name="reported_usernames",
            field=models.JSONField(blank=True, editable=False, null=True),
        ),
        migrations.RunPython(existing_sessions, migrations.RunPython.noop),
    ]
