from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("ldap", "0001_initial"), ("user", "0002_alter_user_email")]

    operations = [
        migrations.CreateModel(
            name="DirectoryUserOrigin",
            fields=[
                (
                    "user",
                    models.OneToOneField(
                        on_delete=models.CASCADE, primary_key=True, serialize=False, to="user.user"
                    ),
                ),
                ("source", models.CharField(max_length=64)),
            ],
        )
    ]
