from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("ldap", "0002_directoryuserorigin")]
    operations = [
        migrations.AddField(
            model_name="directoryuserorigin",
            name="entry_uuid",
            field=models.CharField(blank=True, default="", max_length=64),
        ),
        migrations.AddConstraint(
            model_name="directoryuserorigin",
            constraint=models.UniqueConstraint(
                condition=~models.Q(entry_uuid=""),
                fields=("source", "entry_uuid"),
                name="unique_directory_user_identity",
            ),
        ),
    ]
