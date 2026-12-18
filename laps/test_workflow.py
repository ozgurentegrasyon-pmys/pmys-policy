from datetime import datetime, timezone
from secrets import token_urlsafe
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.conf import settings
from django.core.management import call_command
from django.test import TestCase

from client.models import Client
from integration.models import AgentTask
from laps import services, utils
from laps.models import LapsAccessLog, LapsAssignment, LapsPolicy, LapsSecret


class LapsWorkflowTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("bootstrap_policy", verbosity=0)
        cls.device = Client.objects.create(
            uuid="desktop",
            pmys_device_id="test-machine",
            hostname="desktop",
            group_dn="cn=Lab",
            organization_dn="ou=Lab",
        )

    def setUp(self):
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": settings.PMYS_INTERNAL_TOKEN,
            "HTTP_X_PMYS_USER": "operator",
        }
        self.keys = patch.object(utils, "_F", Fernet(Fernet.generate_key()))
        self.keys.start()
        self.addCleanup(self.keys.stop)

    def request(self, path, data=None, method=None, **headers):
        action = method or ("get" if data is None else "post")
        return getattr(self.client, action)(
            "/laps/api/" + path,
            data=data,
            content_type="application/json",
            **self.headers,
            **headers,
        )

    def test_only_explicit_default_applies_to_unassigned_clients(self):
        self.assertEqual(
            self.request("policies/", {"name": "A", "account_name": "user-a"}).status_code, 201
        )
        target = self.request("clients/desktop/effective-policy/").json()
        self.assertIsNone(target["policy"])
        self.assertEqual(target["account"], "Administrator")
        for name in ("B", "C"):
            self.assertEqual(
                self.request("policies/", {"name": name, "is_default": True}).status_code, 201
            )
        self.assertEqual(LapsPolicy.objects.filter(is_default=True).count(), 1)
        effective = self.request("clients/desktop/effective-policy/").json()
        self.assertEqual(effective["source"], "default")
        self.assertEqual(effective["policy"]["name"], "C")
        item = LapsPolicy.objects.get(name="C")
        self.assertEqual(
            self.request(f"policies/{item.pk}/", {"disabled": True}, method="patch").status_code,
            200,
        )
        self.assertFalse(LapsPolicy.objects.filter(is_default=True).exists())

    def test_assignment_resolves_source_and_supports_returning_to_an_earlier_rule(self):
        first = LapsPolicy.objects.create(name="First", is_default=False)
        second = LapsPolicy.objects.create(name="Second", is_default=False)
        for kind, key in (("org", "ou=Lab"), ("group", "cn=Lab"), ("client", "desktop")):
            selection = {
                "target_type": kind,
                "target_id": key,
                "policy": first.pk,
                "account_name_override": "admin-a",
            }
            self.assertEqual(self.request("assignments/", selection).status_code, 201)
            current = self.request("clients/desktop/effective-policy/").json()
            self.assertEqual(current["source"], kind)
            self.assertEqual(current["account"], "admin-a")
        self.assertEqual(self.request("assignments/", selection).status_code, 200)
        self.assertEqual(
            self.request("assignments/", {**selection, "policy": second.pk}).status_code, 201
        )
        self.assertEqual(self.request("assignments/", selection).status_code, 200)
        self.assertEqual(
            LapsAssignment.objects.filter(target_type="client", enabled=True).get().policy_id,
            first.pk,
        )
        selected = self.request("assignments/list/").json()
        self.assertEqual(len(selected), 4)
        self.assertEqual(len([row for row in selected if row["enabled"]]), 3)
        disabled = self.request("assignments/", {**selection, "target_id": "absent"})
        self.assertEqual(disabled.status_code, 400)
        self.assertTrue(disabled.headers["Content-Type"].startswith("application/json"))
        self.assertEqual(
            self.request(
                "assignments/", {**selection, "account_name_override": "bad name"}
            ).status_code,
            400,
        )

    def test_invalid_inputs_do_not_create_policies_or_grants(self):
        cases = [
            {"length": 7},
            {"length": 129},
            {"account_name": "invalid name"},
            {"readers": "operator"},
            {"readers": [""]},
            {"view_ttl_seconds": 0},
            {"rotation_days": 3651},
            {"post_auth_action": "reset"},
            {"backup_directory": "none"},
            {"rotate_on_unlock": True},
            {"allow_plaintext_backup": True},
            {"rename_admin": True},
            {f"use_{key}": False for key in ("upper", "lower", "digits", "symbols")},
        ]
        for values in cases:
            with self.subTest(values=values):
                self.assertEqual(
                    self.request("policies/", {"name": "test", **values}).status_code, 400
                )
        self.assertFalse(LapsPolicy.objects.exists())
        response = self.request(
            "policies/", {"name": "valid", "readers": ["operator", "second", "operator"]}
        )
        self.assertEqual(response.json()["readers"], ["operator", "second"])
        body = {"client": "desktop", "reason": "Denetim kaydı"}
        for invalid in (
            {"ttl": 0.5},
            {"ttl": "invalid"},
            {"ticket": "x" * 121},
            {"reason": ["abc"]},
        ):
            self.assertEqual(self.request("grants/", {**body, **invalid}).status_code, 400)
        self.assertEqual(self.request("clients/unknown/accounts/").status_code, 404)
        self.assertEqual(self.request("clients/unknown/effective-policy/").status_code, 404)

    def test_access_time_filter_includes_the_complete_day_and_obeys_the_browser_zone(self):
        for hour in (0, 12, 22, 23):
            log = LapsAccessLog.objects.create(client=self.device, action="view", ticket="test-123")
            LapsAccessLog.objects.filter(pk=log.pk).update(
                created_at=datetime(2026, 12, 17, hour, 59, 59, 999999, tzinfo=timezone.utc)
            )
        self.assertEqual(
            self.request("logs/?date_from=2026-12-17&date_to=2026-12-17").json()["total"], 4
        )
        window = self.request(
            "logs/?date_from=2026-12-16T21:00:00Z&until=2026-12-17T21:00:00Z"
        ).json()
        self.assertEqual(window["total"], 2)
        self.assertEqual(self.request("logs/?date_to=2026-02-31").status_code, 400)
        self.assertEqual(
            self.request("logs/?date_from=2026-12-18&date_to=2026-12-17").status_code, 400
        )
        self.assertEqual(self.request("logs/?q=test-123&page=99&page_size=2").json()["page"], 2)

    def test_version_snapshot_survives_later_rotations_and_unknown_legacy_versions_are_blank(self):
        task = services.rotate_now(self.device.pk, "operator")
        self.assertTrue(
            services.accept_secret_result(
                task, {"account": "Administrator", "password": token_urlsafe()}, True
            )
        )
        task.status = "completed"
        task.completed_at = datetime.now(timezone.utc)
        task.save()
        secret = LapsSecret.objects.get()
        old = LapsAccessLog.objects.create(client=self.device, secret=secret, action="view")
        grant = self.request("grants/", {"client": "desktop", "reason": "İşlem kontrolü"})
        self.assertEqual(grant.status_code, 201)
        self.assertIn("no-store", grant.headers["Cache-Control"])
        access = self.request("clients/desktop/secret/", HTTP_X_LAPS_GRANT=grant.json()["grant"])
        self.assertEqual(access.status_code, 200)
        self.assertTrue(bool(access.json().get("password")))
        self.assertEqual(
            self.request(
                "clients/desktop/secret/", HTTP_X_LAPS_GRANT=grant.json()["grant"]
            ).status_code,
            403,
        )
        fresh = services.rotate_now(self.device.pk, "operator")
        self.assertTrue(
            services.accept_secret_result(
                fresh, {"account": "Administrator", "password": token_urlsafe()}, True
            )
        )
        rows = self.request("logs/?action=view").json()["items"]
        versions = {row["id"]: row["secret_version"] for row in rows}
        self.assertIsNone(versions.pop(old.pk))
        self.assertEqual(list(versions.values()), [1])
        self.assertEqual(
            self.request("logs/?action=report").json()["items"][0]["secret_version"], 2
        )
        self.assertFalse(any("password" in row for row in rows))

    def test_bulk_success_and_failure_have_distinct_log_actions(self):
        response = self.request("clients/bulk-rotate/", {"keys": ["desktop", "deleted"]})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["errors"][0]["key"], "deleted")
        self.assertEqual(self.request("logs/?action=bulk_rotate").json()["total"], 1)
        self.assertEqual(self.request("logs/?action=rotate").json()["total"], 0)
        self.assertEqual(AgentTask.objects.count(), 1)
