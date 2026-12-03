from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("client", "0003_client_policies"),
    ]

    operations = [
        migrations.AddField(
            model_name="client",
            name="pmys_device_id",
            field=models.CharField(blank=True, max_length=128, null=True, unique=True),
        ),
    ]
