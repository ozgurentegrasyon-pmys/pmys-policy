from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("laps", "0002_policy_defaults_and_access_versions")]
    operations = [
        migrations.AlterField(
            model_name="lapsassignment",
            name="target_id",
            field=models.CharField(max_length=512),
        ),
    ]
