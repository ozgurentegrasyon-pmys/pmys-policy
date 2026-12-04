from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [
        ("policy", "0006_safe_catalog_defaults"),
        ("user", "0004_user_organization"),
    ]
    operations = [
        migrations.AddField(
            model_name="policy",
            name="target_groups",
            field=models.ManyToManyField(
                blank=True, related_name="policies", to="user.group"
            ),
        ),
        migrations.AddField(
            model_name="policy",
            name="target_organizations",
            field=models.ManyToManyField(
                blank=True, related_name="policies", to="user.organization"
            ),
        ),
        migrations.AlterField(
            model_name="policyassignment",
            name="assigned_to",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.CASCADE,
                related_name="policy_assignments",
                to="user.user",
            ),
        ),
        migrations.AddField(
            model_name="policyassignment",
            name="scope",
            field=models.CharField(default="users", max_length=16),
        ),
        migrations.AddField(
            model_name="policyassignment",
            name="target_id",
            field=models.BigIntegerField(null=True),
        ),
        migrations.AddField(
            model_name="policyassignment",
            name="target_name",
            field=models.CharField(blank=True, max_length=255),
        ),
        migrations.AddField(
            model_name="policyassignment",
            name="action",
            field=models.CharField(default="policy_assigned", max_length=32),
        ),
    ]
