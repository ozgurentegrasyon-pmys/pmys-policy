from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.test import TestCase

from client.models import Client, ClientLog
from directory.sync import full_sync
from integration.tasks import desired_policies
from policy.models import Policy, PolicyAssignment, PolicyType
from user.models import Group, Organization, User


class AssignmentHistoryChanges(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user("pmys-gateway")
        cls.person = User.objects.create(username="deniz")
        cls.team = Group.objects.create(name="Ekip")
        cls.org = Organization.objects.create(name="Kurum")
        cls.device = Client.objects.create(uuid="masa", pmys_device_id="pmys")
        cls.rule = Policy.objects.create(
            name="Ekran kilidi",
            policy_type=PolicyType.objects.create(name="apply_auto_lock_screen"),
            parameters={"minute": 10},
        )

    def setUp(self):
        self.client.defaults["HTTP_X_PMYS_INTERNAL"] = settings.PMYS_INTERNAL_TOKEN

    def assign_all(self):
        for target in (self.person, self.team, self.org, self.device):
            target.policies.add(self.rule)

    def removals(self):
        return PolicyAssignment.objects.filter(action="policy_removed").order_by("scope")

    def test_deleting_an_assigned_rule_records_every_direct_removal(self):
        self.assign_all()
        response = self.client.delete(f"/policy/policies/{self.rule.pk}/")
        self.assertEqual(response.status_code, 204)
        self.assertEqual(
            list(self.removals().values_list("scope", "target_name", "policy_name")),
            [
                ("groups", "Ekip", "Ekran kilidi"),
                ("organizations", "Kurum", "Ekran kilidi"),
                ("users", "deniz", "Ekran kilidi"),
            ],
        )
        self.assertFalse(self.removals().filter(policy__isnull=False).exists())
        self.assertEqual(self.removals().get(scope="users").assigned_to, self.person)
        record = ClientLog.objects.get(action="policy_removed")
        self.assertEqual(record.details["policy_id"], self.rule.pk)
        self.assertEqual(record.details["policy_name"], self.rule.name)

    def test_user_and_group_deletion_preserve_policy_reference(self):
        self.assign_all()
        self.person.delete()
        self.team.delete()
        self.org.delete()
        self.assertEqual(self.removals().filter(policy=self.rule).count(), 3)
        self.assertFalse(self.removals().filter(assigned_to__isnull=False).exists())
        self.rule.delete()
        self.assertEqual(self.removals().count(), 3)
        self.assertFalse(self.removals().filter(policy__isnull=False).exists())

    def test_cascade_records_only_current_assignments(self):
        self.assign_all()
        self.team.organization = self.org
        self.team.save()
        self.person.policies.clear()
        self.org.delete()
        self.rule.policy_type.delete()
        self.assertEqual(PolicyAssignment.objects.count(), 6)
        self.assertEqual(self.removals().count(), 3)
        self.assertEqual(ClientLog.objects.filter(action="policy_removed").count(), 1)

    def test_rolled_back_deletion_leaves_no_history_or_dispatch(self):
        self.assign_all()
        with patch("integration.signals.sync_policies") as notify:
            with self.captureOnCommitCallbacks(execute=True):
                with transaction.atomic():
                    Policy.objects.all().delete()
                    transaction.set_rollback(True)
            notify.assert_not_called()
        self.assertEqual(self.removals().count(), 0)
        self.assertEqual(ClientLog.objects.filter(action="policy_removed").count(), 0)
        self.assertTrue(self.person.policies.filter(pk=self.rule.pk).exists())

    def test_ldap_replacement_closes_history_without_reassigning_the_new_group(self):
        group = {"entryUUID": "group-1", "name": "Ekip", "dn": "cn=Ekip,ou=A,dc=test"}
        branch = {"name": "A", "entryUUID": "org-1", "groups": [group], "users": []}
        full_sync(organizations=[branch])
        original = Group.objects.get(directory_key="group-1")
        original.policies.add(self.rule)
        group["entryUUID"] = "group-2"
        full_sync(organizations=[branch])
        self.assertFalse(Group.objects.get(directory_key="group-2").policies.exists())
        self.assertEqual(self.removals().get().target_id, original.pk)
        full_sync(organizations=[branch])
        self.assertEqual(self.removals().count(), 1)

    def test_detaching_a_local_group_from_a_retired_directory_notifies_its_clients(self):
        full_sync(organizations=[{"entryUUID": "a", "name": "A", "groups": [], "users": []}])
        parent = Organization.objects.get(directory_key="a")
        parent.policies.add(self.rule)
        self.team.organization = parent
        self.team.save()
        self.team.users.add(self.person)
        self.device.users_logged_in.add(self.person)
        self.assertEqual(len(desired_policies(self.device)["policies"]["user"]), 1)
        with patch("integration.signals.sync_policies") as sync:
            with self.captureOnCommitCallbacks(execute=True):
                full_sync(organizations=[])
            sync.assert_called_once_with(self.device)
        self.assertEqual(desired_policies(self.device)["policies"]["user"], [])

    def heartbeat(self, names):
        response = self.client.post(
            "/internal/agent/heartbeat",
            {"device_id": "pmys", "telemetry": {"logged_in_users": names}},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)

    def test_partial_logout_is_visible_while_another_user_remains(self):
        self.heartbeat(["deniz", "eren"])
        self.heartbeat(["deniz"])
        self.heartbeat(["deniz", "deniz"])
        self.assertEqual(ClientLog.objects.count(), 2)
        row = ClientLog.objects.latest("pk")
        self.assertEqual(row.action, "logout")
        self.assertEqual(row.details["users"], ["deniz"])
        self.assertIn("eren", row.details["message"])
        self.assertNotIn("deniz", row.details["message"])
        self.assertEqual(list(self.device.users_logged_in.all()), [self.person])

    def test_overlapping_logins_and_logouts_are_both_searchable(self):
        self.heartbeat(["deniz", "eren"])
        self.heartbeat(["eren", "melis"])
        for name, action in (("deniz", "logout"), ("melis", "login")):
            data = self.client.get("/client/client_logs/", {"action": action, "q": name}).json()
            self.assertEqual(data["count"], 1)
            entry = data["results"][0]["details"]
            self.assertEqual(entry["users"], ["eren", "melis"])
            self.assertIn(name, entry["message"])
            self.assertNotIn("eren", entry["message"])
