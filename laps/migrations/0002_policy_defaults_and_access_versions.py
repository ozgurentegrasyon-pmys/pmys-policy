from django.db import migrations, models


def preserve_default(apps, schema_editor):
    policies = apps.get_model("laps", "LapsPolicy").objects.using(schema_editor.connection.alias)
    current = policies.filter(disabled=False).order_by("-pk").first()
    if current:
        policies.filter(pk=current.pk).update(is_default=True)


class Migration(migrations.Migration):
    dependencies = [("laps", "0001_initial")]
    operations = [
        migrations.AddField(
            model_name="lapspolicy",
            name="is_default",
            field=models.BooleanField(default=False),
        ),
        migrations.RunPython(preserve_default, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="lapspolicy",
            name="is_default",
            field=models.BooleanField(default=True),
        ),
        migrations.AddField(
            model_name="lapsaccesslog",
            name="account_snapshot",
            field=models.CharField(blank=True, default="", max_length=120),
        ),
        migrations.AddField(
            model_name="lapsaccesslog",
            name="secret_version",
            field=models.PositiveIntegerField(blank=True, null=True),
        ),
    ]
