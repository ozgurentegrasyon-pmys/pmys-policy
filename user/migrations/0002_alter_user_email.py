from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("user", "0001_initial")]
    operations = [
        migrations.AlterField(
            model_name="user", name="email", field=models.EmailField(blank=True, max_length=254)
        )
    ]
