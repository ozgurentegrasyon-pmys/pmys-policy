from django.db import migrations, models


def preserve_assignments(apps, schema_editor):
    assignment = apps.get_model("policy", "PolicyAssignment")
    using = schema_editor.connection.alias
    rows = assignment.objects.using(using).select_related("policy__policy_type", "assigned_to")
    for row in rows.iterator(chunk_size=500):
        row.policy_name = row.policy.name
        row.policy_type_name = row.policy.policy_type.name
        if row.assigned_to_id:
            row.target_id = row.target_id or row.assigned_to_id
            row.target_name = row.target_name or row.assigned_to.username
        row.save(
            using=using,
            update_fields=["policy_name", "policy_type_name", "target_id", "target_name"],
        )


class Migration(migrations.Migration):
    dependencies = [("policy", "0007_policy_targets")]
    operations = [
        migrations.AddField(
            model_name="policyassignment",
            name="policy_name",
            field=models.CharField(max_length=255, blank=True),
        ),
        migrations.AddField(
            model_name="policyassignment",
            name="policy_type_name",
            field=models.CharField(max_length=100, blank=True),
        ),
        migrations.RunPython(preserve_assignments, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="policyassignment",
            name="policy",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=models.SET_NULL,
                related_name="assignments",
                to="policy.policy",
            ),
        ),
        migrations.AlterField(
            model_name="policyassignment",
            name="assigned_to",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=models.SET_NULL,
                related_name="policy_assignments",
                to="user.user",
            ),
        ),
    ]
