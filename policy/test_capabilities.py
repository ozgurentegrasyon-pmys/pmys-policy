from unittest.mock import patch

from django.test import TestCase

from client.models import Client
from client.serializers import ClientSerializer
from integration.models import AgentTask
from integration.tasks import desired_policies, dispatch
from policy.capabilities import SUPPORTED
from policy.models import Policy, PolicyAssignment, PolicyType
from policy.serializers import PolicyAssignmentSerializer, PolicySerializer, PolicyTypeSerializer
from user.models import User
from user.serializers import UserSerializer


class AgentCapabilitiesTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        present = PolicyType.objects.create(name=sorted(SUPPORTED)[0])
        legacy = PolicyType.objects.create(name="test_retired_action")
        cls.ok = Policy.objects.create(name="Uygulanabilir", policy_type=present)
        cls.old = Policy.objects.create(name="Önceki tür", policy_type=legacy)
        cls.client_device = Client.objects.create(uuid="device-id")
        cls.user = User.objects.create(username="fixture-user")

    def test_catalog_exposes_support_without_removing_legacy_rows(self):
        for record, expected in [(self.ok, True), (self.old, False)]:
            self.assertEqual(PolicySerializer(record).data["agent_supported"], expected)
            self.assertEqual(PolicyTypeSerializer(record.policy_type).data["agent_supported"], expected)

    def test_new_unsupported_link_is_rejected_old_link_can_remain_or_be_removed(self):
        for obj, serializer, field in [(self.client_device, ClientSerializer, "policy_ids"), (self.user, UserSerializer, "policies")]:
            with self.subTest(resource=field):
                change = serializer(obj, data={field: [self.old.pk]}, partial=True)
                self.assertFalse(change.is_valid())
                self.assertIn(field, change.errors)
                obj.policies.add(self.old)
                keep = serializer(obj, data={field: [self.old.pk, self.ok.pk]}, partial=True)
                self.assertTrue(keep.is_valid(), keep.errors)
                keep.save()
                remove = serializer(obj, data={field: [self.ok.pk]}, partial=True)
                self.assertTrue(remove.is_valid(), remove.errors)
                remove.save()
                self.assertEqual(set(obj.policies.values_list("id", flat=True)), {self.ok.pk})

    def test_explicit_assignment_and_catalog_edits_cannot_change_to_unsupported(self):
        add = PolicyAssignmentSerializer(data={"policy_id": self.old.pk, "assigned_to_id": self.user.pk})
        self.assertFalse(add.is_valid())
        direct = PolicyAssignment.objects.create(policy=self.old, assigned_to=self.user)
        keep = PolicyAssignmentSerializer(direct, data={"policy_id": self.old.pk}, partial=True)
        self.assertTrue(keep.is_valid(), keep.errors)
        self.client_device.policies.add(self.ok)
        edit = PolicySerializer(self.ok, data={"policy_type": self.old.policy_type_id}, partial=True)
        self.assertFalse(edit.is_valid())
        rename = PolicyTypeSerializer(self.ok.policy_type, data={"name": "test_new_unsupported"}, partial=True)
        self.assertFalse(rename.is_valid())

    def test_delivery_excludes_old_links_and_reports_preexisting_incompatible_jobs(self):
        self.client_device.policies.add(self.old, self.ok)
        self.client_device.users_logged_in.add(self.user)
        self.user.policies.add(self.old)
        payload = desired_policies(self.client_device)
        self.assertEqual([p["id"] for p in payload["policies"]["client"]], [self.ok.pk])
        self.assertEqual(payload["policies"]["user"], [])
        payload["policies"]["client"].append({"policy_type__name": self.old.policy_type.name})
        task = AgentTask.objects.create(client=self.client_device, action="apply_policies", payload=payload)
        with patch("integration.tasks.requests.post") as network:
            dispatch(task.pk)
            network.assert_not_called()
        task.refresh_from_db()
        self.assertEqual(task.status, "failed")
        self.assertTrue(task.error)
        self.assertTrue(self.client_device.policies.filter(pk=self.old.pk).exists())
