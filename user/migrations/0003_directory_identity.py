from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("user", "0002_alter_user_email")]

    operations = [
        migrations.AlterField(
            model_name="organization", name="name", field=models.CharField(max_length=255)
        ),
        migrations.AlterField(
            model_name="group", name="name", field=models.CharField(max_length=150)
        ),
        migrations.AddField(
            model_name="organization",
            name="directory_source",
            field=models.CharField(blank=True, default="", editable=False, max_length=64),
        ),
        migrations.AddField(
            model_name="group",
            name="directory_source",
            field=models.CharField(blank=True, default="", editable=False, max_length=64),
        ),
        migrations.AddField(
            model_name="organization",
            name="directory_key",
            field=models.CharField(blank=True, default="", editable=False, max_length=512),
        ),
        migrations.AddField(
            model_name="group",
            name="directory_key",
            field=models.CharField(blank=True, default="", editable=False, max_length=512),
        ),
        migrations.AddConstraint(
            model_name="organization",
            constraint=models.UniqueConstraint(
                fields=["name"],
                condition=models.Q(directory_source=""),
                name="unique_local_organization_name",
            ),
        ),
        migrations.AddConstraint(
            model_name="group",
            constraint=models.UniqueConstraint(
                fields=["name"],
                condition=models.Q(directory_source=""),
                name="unique_local_group_name",
            ),
        ),
        migrations.AddConstraint(
            model_name="organization",
            constraint=models.UniqueConstraint(
                fields=["directory_source", "directory_key"],
                condition=~models.Q(directory_source=""),
                name="unique_directory_organization",
            ),
        ),
        migrations.AddConstraint(
            model_name="group",
            constraint=models.UniqueConstraint(
                fields=["directory_source", "directory_key"],
                condition=~models.Q(directory_source=""),
                name="unique_directory_group",
            ),
        ),
    ]
