import json
from importlib import import_module
from pathlib import Path
from types import SimpleNamespace

from django.apps import apps
from django.db import connection
from django.test import TestCase

from policy.models import Policy, PolicyType


class CatalogDefaultsTests(TestCase):
    def setUp(self):
        seed = json.loads((Path(__file__).parent / "fixtures/policy_seed.json").read_text())
        self.defaults = {
            row["pk"]: row["fields"]["parameters"]
            for row in seed
            if row["model"] == "policy.policy" and row["pk"] in (191, 194)
        }
        kind = PolicyType.objects.create(pk=67, name="check_package_pinning")
        self.pin = Policy.objects.create(
            pk=191,
            name="Paket Sürüm Sabitleme",
            policy_type=kind,
            parameters={"package": "htop", "version": "3.0.5-7"},
        )
        kind = PolicyType.objects.create(pk=216, name="check_shared_directory_permissions")
        self.shared = Policy.objects.create(
            pk=194,
            name="Paylaşılan Dizinlerin İzinleri",
            policy_type=kind,
            parameters={**self.defaults[194], "permissions": "644"},
        )

    def migrate(self):
        migration = import_module("policy.migrations.0006_safe_catalog_defaults")
        migration.update_catalog(apps, SimpleNamespace(connection=connection))
        self.pin.refresh_from_db()
        self.shared.refresh_from_db()

    def test_repeated_upgrade_matches_fresh_seed(self):
        self.migrate()
        self.migrate()
        self.assertEqual(self.pin.parameters, self.defaults[191])
        self.assertEqual(self.shared.parameters, self.defaults[194])
        self.assertEqual(self.pin.parameters["version"], "installed-or-candidate")
        self.assertEqual(self.shared.parameters["permissions"], "750")

    def test_site_customizations_survive_upgrade(self):
        self.pin.parameters = {"package": "htop", "version": "3.2.0-1"}
        self.pin.save()
        expected = {**self.shared.parameters, "directory": "/srv/kurum"}
        self.shared.parameters = expected
        self.shared.save()
        self.migrate()
        self.assertEqual(self.pin.parameters["version"], "3.2.0-1")
        self.assertEqual(self.shared.parameters, expected)
