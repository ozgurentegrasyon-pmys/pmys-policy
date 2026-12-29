from django.db import migrations


def update_catalog(apps, schema_editor):
    database = schema_editor.connection.alias
    policies = apps.get_model("policy", "Policy").objects.using(database)
    types = apps.get_model("policy", "PolicyType").objects.using(database)
    updates = [
        (
            191,
            "Paket Sürüm Sabitleme",
            "check_package_pinning",
            {"package": "htop", "version": "3.0.5-7"},
            "version",
            "installed-or-candidate",
        ),
        (
            194,
            "Paylaşılan Dizinlerin İzinleri",
            "check_shared_directory_permissions",
            {
                "group": "idrisagent",
                "owner": "idrisagent",
                "directory": "/srv/paylasim/",
                "permissions": "644",
            },
            "permissions",
            "750",
        ),
    ]
    for pk, name, kind, previous, field, value in updates:
        policies.filter(pk=pk, name=name, policy_type__name=kind, parameters=previous).update(
            parameters={**previous, field: value}
        )
    types.filter(
        pk=67,
        name="check_package_pinning",
        description="Paket Sürüm Sabitleme: Belirli bir paketin sürümünü sabitler ve güncellenmesini engeller.",
    ).update(
        description="Tam bir Debian sürümü seçin. installed-or-candidate, ilk uygulamada kurulu sürümü veya paket kurulu değilse APT adayını sabitler. Sonraki uygulamalarda aynı sürüm korunur."
    )


class Migration(migrations.Migration):
    dependencies = [("policy", "0005_remove_policy_is_cis")]
    operations = [migrations.RunPython(update_catalog, migrations.RunPython.noop)]
