from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("client", "0001_initial"), ("user", "0001_initial")]
    operations = [
        migrations.AddField(
            model_name="client",
            name="group_dn",
            field=models.CharField(blank=True, db_index=True, max_length=512, null=True),
        ),
        migrations.AddField(
            model_name="client", name="last_seen", field=models.DateTimeField(blank=True, null=True)
        ),
        migrations.AddField(
            model_name="client",
            name="organization_dn",
            field=models.CharField(blank=True, db_index=True, max_length=512, null=True),
        ),
        migrations.AddField(
            model_name="client",
            name="user_dn",
            field=models.CharField(blank=True, db_index=True, max_length=512, null=True),
        ),
        migrations.AlterField(
            model_name="client", name="uuid", field=models.CharField(max_length=200, unique=True)
        ),
        migrations.AddIndex(
            model_name="client",
            index=models.Index(fields=["organization_dn"], name="client_clie_organiz_31ed84_idx"),
        ),
        migrations.AddIndex(
            model_name="client",
            index=models.Index(fields=["group_dn"], name="client_clie_group_d_fa4ba6_idx"),
        ),
        migrations.AddIndex(
            model_name="client",
            index=models.Index(fields=["user_dn"], name="client_clie_user_dn_16478f_idx"),
        ),
        migrations.AddIndex(
            model_name="client",
            index=models.Index(fields=["last_seen"], name="client_clie_last_se_63a9ee_idx"),
        ),
    ]
