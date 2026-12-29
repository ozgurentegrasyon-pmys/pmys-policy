from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from user.models import Group, Organization, User
from . import services
from .models import DirectoryUserOrigin
from .sync import full_sync, source_key
from .utils import b64
from .write import DirectoryConflict, delete_policy_record


class DirectoryEditTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user(username="pmys-gateway")

    def setUp(self):
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL=settings.PMYS_INTERNAL_TOKEN, HTTP_X_PMYS_USER="operator"
        )
        self.org = {
            "dn": services.org_dn("Birim"),
            "name": "Birim",
            "entryUUID": "org",
            "description": "",
            "groups": [],
            "users": [],
        }
        self.tree = {"domain": "dc=example", "organizations": [self.org]}
        for path in ("directory.services.load_tree", "directory.sync.load_tree"):
            self.enterContext(patch(path, return_value=self.tree))

    def write(self, method, path, data):
        return getattr(self.client, method)(path, data=data, content_type="application/json")

    def test_malformed_payloads_are_rejected_before_a_directory_change(self):
        with (
            patch("directory.services.create_organization") as create,
            patch("directory.services.create_user") as new,
        ):
            for url, data in [
                ("users/", []),
                ("organizations/", 3),
                ("groups/", None),
                ("organizations/", {"name": "A", "description": 23}),
                (
                    "users/",
                    {"organizationDn": self.org["dn"], "user": {"uid": "ali", "mail": "yanlis"}},
                ),
            ]:
                with self.subTest(url=url, data=data):
                    self.assertEqual(self.write("post", "/ldap/api/" + url, data).status_code, 400)
            create.assert_not_called()
            new.assert_not_called()

    def test_ldap_edit_delete_and_rename_are_bound_to_the_read_record(self):
        path = "/ldap/api/organizations/" + b64(self.org["dn"]) + "/"
        data = self.client.get("/ldap/api/tree/").json()["organizations"][0]
        self.assertNotIn("entryUUID", data)
        key = data["revision"]
        with (
            patch("directory.services.update_organization") as save,
            patch("directory.services.delete_organization") as delete,
        ):
            self.org["description"] = "Değişti"
            result = self.write("put", path, {"name": "Yeni", "expected_revision": key})
            self.assertEqual(result.status_code, 409)
            self.org.update(description="", entryUUID="yeni")
            self.assertEqual(
                self.write("delete", path, {"expected_revision": key}).status_code, 409
            )
            save.assert_not_called()
            delete.assert_not_called()

    @override_settings(AUTH_LDAP_SERVER_URI="", AUTH_LDAP_BIND_DN="")
    def test_stale_local_member_lists_are_not_submitted_or_deleted(self):
        group = Group.objects.create(name="Birim")
        user = User.objects.create(username="eren")
        path = f"/user/groups/{group.id}/"
        key = self.client.get(path).json()["revision"]
        group.users.add(user)
        for action in ("patch", "delete"):
            self.assertEqual(
                self.write(action, path, {"users": [], "expected_revision": key}).status_code, 409
            )
        self.assertTrue(group.users.filter(pk=user.pk).exists())
        key = self.client.get(path).json()["revision"]
        self.assertEqual(
            self.write("patch", path, {"users": [], "expected_revision": key}).status_code, 200
        )
        self.assertFalse(group.users.exists())

    @override_settings(AUTH_LDAP_SERVER_URI="", AUTH_LDAP_BIND_DN="")
    def test_stale_organization_and_account_changes_are_blocked(self):
        org = Organization.objects.create(name="Birim")
        user = User.objects.create(username="deniz", organization=org)
        for path, data in (
            (f"/user/users/{user.pk}/", {"is_active": False}),
            (f"/user/organizations/{org.pk}/", {"name": "Diğer"}),
        ):
            key = self.client.get(path).json()["revision"]
            self.assertEqual(
                self.write("patch", path, {**data, "expected_revision": key}).status_code, 200
            )
            self.assertEqual(
                self.write("patch", path, {**data, "expected_revision": key}).status_code, 409
            )

    def test_deleted_ldap_identity_can_be_retired_without_calling_ldap_delete(self):
        user = User.objects.create(username="deniz", is_active=False)
        DirectoryUserOrigin.objects.create(source=source_key(), user=user, entry_uuid="uid1")
        with patch("directory.services.delete_user") as remove:
            delete_policy_record(user)
            self.assertFalse(User.objects.exists())
            remove.assert_not_called()

    def test_renamed_and_replaced_accounts_are_not_treated_as_retired(self):
        user = User.objects.create(username="deniz", is_active=False)
        DirectoryUserOrigin.objects.create(source=source_key(), user=user, entry_uuid="uid1")
        with patch("directory.services.delete_user") as remove:
            for uid, uuid in (("yenideniz", "uid1"), ("deniz", "uid2")):
                self.org["users"] = [
                    {"uid": uid, "entryUUID": uuid, "dn": services.user_dn(uid, self.org["dn"])}
                ]
                with self.assertRaises(DirectoryConflict):
                    delete_policy_record(user)
            remove.assert_not_called()
        self.assertTrue(User.objects.filter(pk=user.pk).exists())

    def test_case_variants_in_one_sync_cannot_split_memberships(self):
        from .ldap_client import LDAPUnavailable

        self.org["users"] = [
            {"uid": name, "entryUUID": name, "dn": services.user_dn(name, self.org["dn"])}
            for name in ("Deniz", "deniz")
        ]
        with self.assertRaises(LDAPUnavailable):
            full_sync()
        self.assertFalse(User.objects.exists())

    @override_settings(AUTH_LDAP_SERVER_URI="", AUTH_LDAP_BIND_DN="")
    def test_unconfigured_directory_does_not_allow_deleting_occupied_containers(self):
        org = Organization.objects.create(name="Merkez")
        group = Group.objects.create(name="Şube", organization=org)
        user = User.objects.create(username="ekin", organization=org)
        group.users.add(user)
        for path in (f"/user/groups/{group.pk}/", f"/user/organizations/{org.pk}/"):
            self.assertEqual(self.client.delete(path).status_code, 409)
        self.assertTrue(group.users.filter(pk=user.pk).exists())
        self.assertTrue(org.groups.filter(pk=group.pk).exists())

    def test_policy_group_cannot_delete_a_member_missing_from_local_mirror(self):
        entry = {
            "name": "Ekip",
            "entryUUID": "team",
            "dn": services.group_dn("Ekip", self.org["dn"]),
            "members": ["uid=dis,ou=diger,dc=test"],
            "memberUids": [],
        }
        self.org["groups"] = [entry]
        full_sync()
        group = Group.objects.get(directory_key="team")
        self.assertFalse(group.users.exists())
        with patch("directory.services.delete_group") as delete:
            with self.assertRaises(DirectoryConflict):
                delete_policy_record(group)
            delete.assert_not_called()

    @override_settings(AUTH_LDAP_SERVER_URI="", AUTH_LDAP_BIND_DN="")
    def test_old_profile_cannot_remove_policies_assigned_after_review(self):
        from policy.models import Policy, PolicyType

        user = User.objects.create(username="ekin")
        kind = PolicyType.objects.create(name="apply_auto_lock_screen")
        rule = Policy.objects.create(name="Kilit", policy_type=kind, parameters={"minute": "5"})
        path = f"/user/users/{user.pk}/"
        revision = self.client.get(path).json()["revision"]
        user.policies.add(rule)
        data = {"policies": [], "expected_revision": revision}
        self.assertEqual(self.write("patch", path, data).status_code, 409)
        self.assertTrue(user.policies.filter(pk=rule.pk).exists())
        data["expected_revision"] = self.client.get(path).json()["revision"]
        self.assertEqual(self.write("patch", path, data).status_code, 200)
        self.assertFalse(user.policies.exists())

    def test_failed_reconciliation_prevents_destructive_ldap_operations(self):
        group = {
            "dn": services.group_dn("Destek", self.org["dn"]),
            "name": "Destek",
            "entryUUID": "grup",
            "members": [],
            "memberUids": [],
        }
        user = {"dn": services.user_dn("ada", self.org["dn"]), "uid": "ada", "entryUUID": "ada-id"}
        for kind, item in (("organization", self.org), ("group", group), ("user", user)):
            self.org["groups"] = [group] if kind == "group" else []
            self.org["users"] = [user] if kind == "user" else []
            path = f"/ldap/api/{kind}s/" + b64(item["dn"]) + "/"
            with (
                self.subTest(kind=kind),
                patch("directory.services.delete_" + kind) as remove,
                patch("directory.views.full_sync", side_effect=services.LDAPUnavailable()),
            ):
                self.assertEqual(self.write("delete", path, {}).status_code, 503)
                remove.assert_not_called()

    def test_policy_delete_checks_the_local_operation_before_removing_an_ldap_user(self):
        from rest_framework.exceptions import ValidationError

        self.org["users"] = [
            {"dn": services.user_dn("ekin", self.org["dn"]), "uid": "ekin", "entryUUID": "ekin-id"}
        ]
        full_sync()
        row = User.objects.get(username="ekin")
        with (
            patch.object(row, "delete", side_effect=ValidationError("İşlem reddedildi.")),
            patch("directory.services.delete_user") as remove,
        ):
            with self.assertRaises(ValidationError):
                delete_policy_record(row)
            remove.assert_not_called()
        self.assertTrue(User.objects.filter(pk=row.pk).exists())
