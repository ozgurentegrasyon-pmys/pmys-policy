from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("client", "0002_client_group_dn_client_last_seen_and_more"),
        ("policy", "0005_remove_policy_is_cis"),
    ]
    operations = [
        migrations.AddField(
            model_name="client",
            name="policies",
            field=models.ManyToManyField(blank=True, related_name="clients", to="policy.policy"),
        )
    ]
