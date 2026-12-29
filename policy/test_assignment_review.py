from django.test import TestCase
from rest_framework.exceptions import ValidationError

from client.models import Client
from client.serializers import ClientSerializer
from policy.models import Policy, PolicyAssignment, PolicyType
from policy.parameters import AssignmentConflict
from policy.serializers import PolicyAssignmentSerializer, PolicySerializer, PolicyTypeSerializer
from user.models import User
from user.serializers import UserSerializer


class AssignmentReviewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.kind = PolicyType.objects.create(name="apply_auto_lock_screen")
        cls.legacy = PolicyType.objects.create(name="old_action")
        cls.rule = Policy.objects.create(
            name="Süre", policy_type=cls.kind, parameters={"minute": 5}
        )
        cls.person = User.objects.create(username="deniz")
        cls.device = Client.objects.create(uuid="cihaz")

    def test_direct_assignment_rechecks_the_selected_rule(self):
        form = PolicyAssignmentSerializer(
            data={"policy_id": self.rule.pk, "assigned_to_id": self.person.pk}
        )
        form.is_valid(raise_exception=True)
        Policy.objects.filter(pk=self.rule.pk).update(policy_type=self.legacy)
        with self.assertRaises(AssignmentConflict):
            form.save()
        self.assertFalse(self.person.policies.exists())
        self.assertFalse(PolicyAssignment.objects.exists())

    def test_rule_edited_during_review_is_not_assigned_to_an_existing_client(self):
        form = ClientSerializer(self.device, data={"policy_ids": [self.rule.pk]}, partial=True)
        form.is_valid(raise_exception=True)
        Policy.objects.filter(pk=self.rule.pk).update(parameters={"minute": 90})
        with self.assertRaises(AssignmentConflict):
            form.save()
        self.assertFalse(self.device.policies.exists())

    def test_rule_edited_during_review_does_not_change_the_selected_person(self):
        form = UserSerializer(
            self.person, data={"first_name": "Yeni", "policies": [self.rule.pk]}, partial=True
        )
        form.is_valid(raise_exception=True)
        Policy.objects.filter(pk=self.rule.pk).update(policy_type=self.legacy)
        with self.assertRaises(AssignmentConflict):
            form.save()
        self.person.refresh_from_db()
        self.assertEqual(self.person.first_name, "")
        self.assertFalse(self.person.policies.exists())

    def test_deletion_during_review_does_not_leave_a_partial_user(self):
        form = UserSerializer(data={"username": "melis", "policies": [self.rule.pk]})
        form.is_valid(raise_exception=True)
        self.rule.delete()
        with self.assertRaises(AssignmentConflict):
            form.save()
        self.assertFalse(User.objects.filter(username="melis").exists())

    def test_new_assignment_blocks_a_pending_change_to_an_unsupported_kind(self):
        form = PolicySerializer(self.rule, data={"policy_type": self.legacy.pk}, partial=True)
        form.is_valid(raise_exception=True)
        self.person.policies.add(self.rule)
        with self.assertRaises((AssignmentConflict, ValidationError)):
            form.save()
        self.rule.refresh_from_db()
        self.assertEqual(self.rule.policy_type_id, self.kind.pk)

    def test_new_assignment_blocks_renaming_a_kind_to_an_unsupported_action(self):
        form = PolicyTypeSerializer(self.kind, data={"name": "older_action"}, partial=True)
        form.is_valid(raise_exception=True)
        self.person.policies.add(self.rule)
        with self.assertRaises((AssignmentConflict, ValidationError)):
            form.save()
        self.kind.refresh_from_db()
        self.assertEqual(self.kind.name, "apply_auto_lock_screen")
