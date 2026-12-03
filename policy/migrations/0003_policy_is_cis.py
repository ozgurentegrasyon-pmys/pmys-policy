from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("policy", "0002_initial")]
    operations = [
        migrations.AddField(
            model_name="policy",
            name="is_cis",
            field=models.BooleanField(default=False, verbose_name="CIS Tipi mi?"),
        )
    ]
