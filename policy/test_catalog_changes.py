from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase

from policy.models import Policy, PolicyAssignment, PolicyType
from policy.parameters import revision
from policy.serializers import PolicySerializer
from user.models import Group, User


class CatalogMutationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user("pmys-gateway")
        cls.kind = PolicyType.objects.create(name="apply_auto_lock_screen")
        cls.rule = Policy.objects.create(
            name="Süre", policy_type=cls.kind, parameters={"minute": "5"}
        )
        cls.person = User.objects.create(username="tester")
        cls.group = Group.objects.create(name="Grup")

    def setUp(self):
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL=settings.PMYS_INTERNAL_TOKEN, HTTP_X_PMYS_USER="operator"
        )
        self.detail = f"/policy/policies/{self.rule.pk}/"
        self.change = {
            "targets": {"users": [self.person.pk], "groups": [self.group.pk]},
            "add": [self.rule.pk],
            "expected_revisions": {str(self.rule.pk): revision(self.rule)},
            "expected_policies": {
                "users": {str(self.person.pk): []},
                "groups": {str(self.group.pk): []},
            },
        }

    def assign(self, **fields):
        return self.client.patch(
            "/policy/targets/", {**self.change, **fields}, content_type="application/json"
        )

    def test_stale_delete_keeps_newer_policy_and_existing_assignments(self):
        self.person.policies.add(self.rule)
        old = revision(self.rule)
        self.rule.parameters = {"minute": "7"}
        self.rule.save()
        payload = {"expected_revision": old}
        result = self.client.delete(self.detail, payload, content_type="application/json")
        self.assertEqual(result.status_code, 409)
        self.assertTrue(self.person.policies.filter(pk=self.rule.pk).exists())
        payload["expected_revision"] = revision(self.rule)
        self.assertEqual(
            self.client.delete(self.detail, payload, content_type="application/json").status_code,
            204,
        )

    def test_policy_changed_between_review_and_confirmation_aborts_whole_assignment(self):
        self.rule.name = "Yeni süre"
        self.rule.save()
        self.assertEqual(self.assign().status_code, 409)
        self.assertFalse(self.person.policies.exists())
        self.assertFalse(self.group.policies.exists())
        self.assertFalse(PolicyAssignment.objects.exists())

    def test_changed_group_cancels_other_targets_in_same_transaction(self):
        self.group.policies.add(self.rule)
        before = PolicyAssignment.objects.count()
        self.assertEqual(self.assign().status_code, 409)
        self.assertFalse(self.person.policies.exists())
        self.assertEqual(PolicyAssignment.objects.count(), before)

    def test_renamed_target_invalidates_confirmation(self):
        rows = self.client.get("/policy/targets/").json()
        expected = {
            scope: {str(row["id"]): row["revision"] for row in rows[scope]}
            for scope in ("users", "groups")
        }
        self.group.name = "Yeni isim"
        self.group.save(update_fields=["name"])
        self.assertEqual(self.assign(expected_targets=expected).status_code, 409)
        self.assertFalse(self.person.policies.exists())
        self.assertFalse(self.group.policies.exists())

    def test_unrelated_assignments_are_untouched(self):
        other = Policy.objects.create(
            name="Diğer", policy_type=self.kind, parameters={"minute": "20"}
        )
        self.person.policies.add(other)
        self.assertEqual(self.assign().json(), {"updated": 2})
        self.assertSetEqual(
            set(self.person.policies.values_list("pk", flat=True)), {self.rule.pk, other.pk}
        )

    def test_empty_or_partial_confirmation_is_rejected(self):
        for changes in (
            {"add": []},
            {"expected_revisions": {}},
            {"expected_policies": {"users": {}}},
        ):
            with self.subTest(changes=changes):
                self.assertEqual(self.assign(**changes).status_code, 400)
        self.assertFalse(self.group.policies.exists())

    def test_incomplete_account_and_boot_templates_cannot_be_assigned(self):
        for name, params in (
            ("apply_root_account_access", {"action": "set_password", "password": "   "}),
            ("enforce_bootloader_password", {"grub_user": "test"}),
        ):
            kind = PolicyType.objects.create(name=name)
            entry = Policy.objects.create(name=name, policy_type=kind, parameters=params)
            with self.subTest(name=name):
                self.assertTrue(PolicySerializer(entry).data["assignment_warning"])
                response = self.client.patch(
                    "/policy/targets/",
                    {"targets": {"users": [self.person.pk]}, "add": [entry.pk]},
                    content_type="application/json",
                )
                self.assertEqual(response.status_code, 400)
                self.assertFalse(self.person.policies.exists())

    def test_catalog_reads_all_types_without_per_row_queries(self):
        from django.test.utils import CaptureQueriesContext
        from django.db import connection

        for index in range(9):
            Policy.objects.create(
                name=f"Süre {index}", policy_type=self.kind, parameters={"minute": str(index)}
            )
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get("/policy/policies/?paginate=false")
        self.assertEqual(response.status_code, 200)
        self.assertLessEqual(sum("policy_policytype" in query["sql"] for query in queries), 1)
