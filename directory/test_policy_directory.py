from unittest.mock import patch

from django.test import TestCase
from rest_framework.exceptions import ValidationError

from directory.models import DirectoryUserOrigin
from directory.sync import full_sync
from directory.write import DirectoryConflict, save_policy_record
from user.models import Organization, User
from user.serializers import UserSerializer


class PolicyDirectoryTests(TestCase):
    def setUp(self):
        self.org = {
            "entryUUID": "org-a",
            "dn": "ou=A,dc=fixture",
            "name": "A",
            "description": "",
            "groups": [],
            "users": [],
        }
        self.tree = {"organizations": [self.org]}
        loader = patch("directory.sync.load_tree", return_value=self.tree)
        self.addCleanup(loader.stop)
        loader.start()
        reader = patch("directory.write.services.load_tree", return_value=self.tree)
        self.addCleanup(reader.stop)
        reader.start()
        full_sync()
        self.department = Organization.objects.get(directory_key="org-a")

    def entry(self, uid, key):
        return {
            "dn": f"uid={uid},ou=A,dc=fixture",
            "entryUUID": key,
            "uid": uid,
            "givenName": "Deniz",
            "sn": "Örnek",
            "mail": "",
            "isActive": True,
            "groups": [],
        }

    def prepare(self, user, data):
        serializer = UserSerializer(user, data=data, partial=True)
        serializer.is_valid(raise_exception=True)
        return serializer

    def test_directory_rename_keeps_the_account_and_its_organization(self):
        self.org["users"] = [self.entry("deniz", "uuid-a")]
        full_sync()
        pk = User.objects.get(username="deniz").pk
        self.org["users"] = [self.entry("deniz-yeni", "uuid-a")]
        full_sync()
        account = User.objects.get(pk=pk)
        self.assertEqual(account.username, "deniz-yeni")
        self.assertEqual(account.organization, self.department)
        self.assertEqual(User.objects.count(), 1)

    def test_recreated_directory_uid_does_not_inherit_another_identity(self):
        self.org["users"] = [self.entry("deniz", "uuid-a")]
        full_sync()
        account = User.objects.get(username="deniz")
        self.org["users"] = [self.entry("deniz", "uuid-b")]
        full_sync()
        account.refresh_from_db()
        self.assertFalse(account.is_active)
        self.assertEqual(account.directoryuserorigin.entry_uuid, "uuid-a")

    def test_local_user_does_not_adopt_a_different_directory_account(self):
        local = User.objects.create(username="deniz")
        self.org["users"] = [self.entry("deniz", "uuid-a")]
        form = self.prepare(local, {"organization": self.department.pk})
        with self.assertRaises(DirectoryConflict):
            save_policy_record(form)
        local.refresh_from_db()
        self.assertIsNone(local.organization)
        self.assertFalse(DirectoryUserOrigin.objects.filter(user=local).exists())

    def test_failed_promotion_rolls_back_both_sides(self):
        local = User.objects.create(username="deniz")
        form = self.prepare(local, {"organization": self.department.pk})
        dn = self.entry("deniz", "uuid-a")["dn"]
        with (
            patch("directory.write.services.create_user", return_value=dn),
            patch("directory.write.services.delete_user") as remove,
            patch("directory.write.identity", return_value="uuid-a"),
            patch("directory.write.full_sync", side_effect=ValidationError("test")),
        ):
            with self.assertRaises(ValidationError):
                save_policy_record(form)
        remove.assert_called_once_with(dn)
        local.refresh_from_db()
        self.assertIsNone(local.organization_id)
        self.assertFalse(DirectoryUserOrigin.objects.filter(user=local).exists())

    def test_local_policy_update_needs_no_directory_account(self):
        user = User.objects.create(username="deniz")
        form = self.prepare(user, {"policies": []})
        with patch("directory.write.Directory") as reader:
            save_policy_record(form)
        reader.assert_not_called()
        self.assertFalse(DirectoryUserOrigin.objects.filter(user=user).exists())

    def test_case_variant_of_a_local_user_does_not_create_a_duplicate(self):
        local = User.objects.create(username="Deniz")
        self.org["users"] = [self.entry("deniz", "uuid-a")]
        full_sync()
        self.assertEqual(list(User.objects.values_list("pk", flat=True)), [local.pk])
        self.assertFalse(DirectoryUserOrigin.objects.filter(user=local).exists())

    def test_removing_a_directory_user_notifies_clients_even_without_groups(self):
        from client.models import Client

        self.org["users"] = [self.entry("deniz", "uuid-a")]
        full_sync()
        account = User.objects.get(username="deniz")
        machine = Client.objects.create(uuid="desktop", pmys_device_id="qa")
        machine.users_logged_in.add(account)
        self.org["users"].clear()
        with patch("integration.signals.sync_policies") as sync:
            with self.captureOnCommitCallbacks(execute=True):
                full_sync()
            sync.assert_called_once_with(machine)
        account.refresh_from_db()
        self.assertFalse(account.is_active)
