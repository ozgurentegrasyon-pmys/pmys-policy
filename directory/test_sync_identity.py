from unittest.mock import patch

from django.test import TestCase

from directory.ldap_client import LDAPUnavailable
from directory.sync import full_sync
from user.models import Group, Organization, User


class DirectoryIdentityTests(TestCase):
    def setUp(self):
        self.organizations = []
        load_tree = patch("directory.sync.load_tree", return_value={"organizations": self.organizations})
        self.addCleanup(load_tree.stop)
        load_tree.start()

    def branch(self, code):
        org_dn = f"ou={code},dc=fixture"
        group_dn = f"cn=Ekip,{org_dn}"
        account = {"uid": code.lower(), "dn": f"uid={code.lower()},{group_dn}"}
        group = {"name": "Ekip", "entryUUID": "grup-" + code, "dn": group_dn, "members": [account["dn"]]}
        org = {"name": code, "entryUUID": "birim-" + code, "dn": org_dn, "groups": [group], "users": [account]}
        self.organizations.append(org)
        return org

    def test_recreated_group_does_not_acquire_local_members_from_previous_identity(self):
        self.branch("A")
        full_sync()
        old = Group.objects.get(directory_key="grup-A")
        local = User.objects.create(username="yerel")
        old.users.add(local)
        self.organizations[0]["groups"][0]["entryUUID"] = "yeni-grup"
        full_sync()
        new = Group.objects.get(directory_key="yeni-grup")
        self.assertNotEqual(new.pk, old.pk)
        self.assertFalse(new.users.filter(pk=local.pk).exists())

    def test_stale_directory_containers_preserve_local_names_and_groups(self):
        org = self.branch("A")
        local_org = Organization.objects.create(name=org["name"])
        local_group = Group.objects.create(name="Ekip", organization=local_org)
        local_user = User.objects.create(username="a", first_name="Yerel")
        full_sync()
        owned = Organization.objects.get(directory_key="birim-A")
        child = Group.objects.create(name="Elle eklenen", organization=owned)
        self.organizations.clear()
        full_sync()
        self.assertEqual(list(Organization.objects.values_list("pk", flat=True)), [local_org.pk])
        child.refresh_from_db()
        self.assertIsNone(child.organization_id)
        local_group.refresh_from_db()
        self.assertEqual(local_group.organization_id, local_org.pk)
        local_user.refresh_from_db()
        self.assertTrue(local_user.is_active)
        self.assertEqual(local_user.first_name, "Yerel")

    def test_unreadable_identity_aborts_the_whole_snapshot(self):
        self.branch("A")
        full_sync()
        old = Group.objects.get()
        self.organizations.clear()
        self.branch("B")["groups"][0].pop("entryUUID")
        with self.assertRaises(LDAPUnavailable):
            full_sync()
        self.assertEqual(list(Group.objects.values_list("pk", flat=True)), [old.pk])
        self.assertFalse(Organization.objects.filter(name="B").exists())

    def test_ambiguous_usernames_cannot_merge_memberships_across_organizations(self):
        self.branch("A")
        self.branch("B")["users"][0]["uid"] = "a"
        with self.assertRaises(LDAPUnavailable):
            full_sync()
        self.assertFalse(User.objects.exists())
        self.assertFalse(Group.objects.exists())
