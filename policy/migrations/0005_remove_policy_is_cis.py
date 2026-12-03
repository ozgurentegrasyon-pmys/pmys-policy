from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("policy", "0004_policytype_is_cis")]
    operations = [migrations.RemoveField(model_name="policy", name="is_cis")]
