from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("policy", "0003_policy_is_cis")]
    operations = [
        migrations.AddField(
            model_name="policytype",
            name="is_cis",
            field=models.BooleanField(default=False, verbose_name="CIS Tipi mi?"),
        )
    ]
