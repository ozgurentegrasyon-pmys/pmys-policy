from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("laps", "0003_assignment_target_length")]
    operations = [
        migrations.AddField(
            model_name="lapsaccessgrant",
            name="target_revision",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
    ]
