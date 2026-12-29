from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from django.test import SimpleTestCase

from . import services
from .ldap_client import LDAPUnavailable


class DirectoryWriteTests(SimpleTestCase):
    def setUp(self):
        connection = self.enterContext(patch("directory.services.ldap_conn"))
        self.ldap = connection.return_value.__enter__.return_value
        self.dn = "uid=kaya,ou=Ofis,dc=example"
        self.groups = ["cn=Bir,ou=Ofis,dc=example", "cn=İki,ou=Ofis,dc=example"]

    def page(self, items, cookie=b""):
        self.ldap.entries = items
        self.ldap.result = {
            "result": 0,
            "controls": {"1.2.840.113556.1.4.319": {"value": {"cookie": cookie}}},
        }

    def test_number_allocation_reads_the_last_page(self):
        def search(*args, **kwargs):
            number = 12800 if kwargs.get("paged_cookie") else 10200
            self.page([SimpleNamespace(uidNumber=number)], b"next" if number == 10200 else b"")

        self.ldap.search.side_effect = search
        self.assertEqual(services._next_number("uidNumber"), 12801)

    def test_container_rename_updates_members_on_every_page(self):
        def search(*args, **kwargs):
            offset = int(bool(kwargs.get("paged_cookie")))
            group = SimpleNamespace(
                entry_dn=self.groups[offset], entry_attributes_as_dict={"member": [self.dn]}
            )
            self.page([group], b"" if offset else b"next")

        self.ldap.search.side_effect = search
        services._rewrite_members(self.ldap, "ou=Ofis,dc=example", "ou=Merkez,dc=example")
        self.assertEqual([item.args[0] for item in self.ldap.modify.call_args_list], self.groups)

    def membership_search(self, base, *args, **kwargs):
        if base == self.dn:
            person = MagicMock()
            person.__getitem__.return_value.value = "kaya"
            self.page([person])
        else:
            offset = int(bool(kwargs.get("paged_cookie")))
            self.page([SimpleNamespace(entry_dn=self.groups[offset])], b"" if offset else b"next")

    def test_delete_unlinks_all_membership_pages(self):
        self.ldap.search.side_effect = self.membership_search
        with patch("directory.services.remove_membership") as remove:
            self.assertEqual(services.delete_user(self.dn), "kaya")
            self.assertEqual(
                remove.call_args_list, [call(self.dn, group, "kaya") for group in self.groups]
            )

    def test_membership_connection_loss_restores_the_preceding_group(self):
        def search(base, *args, **kwargs):
            if base == self.dn:
                self.membership_search(base)
            else:
                self.page([SimpleNamespace(entry_dn=group) for group in self.groups])

        self.ldap.search.side_effect = search
        restore = {"member": [(services.ADD, [self.dn])]}
        with patch(
            "directory.services.remove_membership", side_effect=[restore, LDAPUnavailable()]
        ):
            with self.assertRaises(LDAPUnavailable):
                services.delete_user(self.dn)
        self.ldap.delete.assert_not_called()
        self.ldap.modify.assert_called_once_with(self.groups[0], restore)

    def test_failed_membership_read_rolls_back_container_rename(self):
        self.ldap.modify_dn.return_value = True
        with patch("directory.services._rewrite_members", side_effect=[LDAPUnavailable(), None]):
            with self.assertRaises(LDAPUnavailable):
                services.update_organization("ou=Ofis,dc=example", "Merkez")
        self.assertEqual(
            self.ldap.modify_dn.call_args_list,
            [
                call("ou=Ofis,dc=example", "ou=Merkez", True, None),
                call("ou=Merkez,dc=example", "ou=Ofis", True, None),
            ],
        )
