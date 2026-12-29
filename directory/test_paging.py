from unittest.mock import patch

from django.test import SimpleTestCase

from directory import services
from directory.ldap_client import LDAPUnavailable


class DirectoryPagingTests(SimpleTestCase):
    class Entry:
        entry_attributes_as_dict = {}

        def __init__(self, dn):
            self.entry_dn = dn

    def setUp(self):
        ldap = self.enterContext(patch("directory.services.ldap_conn"))
        self.ldap = ldap.return_value.__enter__.return_value
        self.base = services.org_container_base()
        self.org = "ou=Birim," + self.base

    def page(self, entries, cookie=b"", code=0):
        self.ldap.entries = [self.Entry(dn) for dn in entries]
        control = {"value": {"cookie": cookie}}
        self.ldap.result = {"result": code, "controls": {"1.2.840.113556.1.4.319": control}}

    def test_users_and_groups_are_read_through_the_last_page(self):
        def search(search_base, search_filter, **options):
            if search_base == self.base:
                self.page([self.org])
                return
            field = "uid" if "posixAccount" in search_filter else "cn"
            index = 2 if options.get("paged_cookie") else 1
            self.page([f"{field}=test{index},{self.org}"], b"next" if index == 1 else b"")

        self.ldap.search.side_effect = search
        org = services.load_tree()["organizations"][0]
        self.assertEqual(len(org["users"]), 2)
        self.assertEqual(len(org["groups"]), 2)

    def test_partial_search_is_never_returned_as_a_complete_directory(self):
        def search(search_base, **options):
            if search_base == self.base:
                self.page([self.org])
            elif options.get("paged_cookie"):
                self.page([], code=4)
            else:
                self.page([], b"next")

        self.ldap.search.side_effect = search
        with self.assertRaises(LDAPUnavailable):
            services.load_tree()

    def test_repeated_page_is_not_accepted_as_a_larger_directory(self):
        calls = 0

        def search(*args, **kwargs):
            nonlocal calls
            calls += 1
            self.page([self.org], b"more" if calls < 3 else b"")

        self.ldap.search.side_effect = search
        with self.assertRaises(LDAPUnavailable):
            services._paged_entries(self.ldap, search_base=self.base)
        self.assertEqual(calls, 2)

    def test_group_names_and_dns_cover_memberships_in_other_organizations(self):
        other = "ou=Merkez," + self.base
        user = "uid=ada," + self.org
        group = "cn=Ofis," + other

        def search(search_base, search_filter, **options):
            if search_base == self.base:
                self.page([self.org, other])
            elif search_base == self.org and "posixAccount" in search_filter:
                self.page([user])
            elif search_base == other and "posixAccount" not in search_filter:
                self.page([group])
                self.ldap.entries[0].entry_attributes_as_dict = {"member": [user.upper()]}
            else:
                self.page([])

        self.ldap.search.side_effect = search

        def attribute(entry, key, default=None):
            return {"cn": "Ofis", "uid": "ada"}.get(key, default)

        with patch("directory.services._attr", side_effect=attribute):
            person = services.load_tree()["organizations"][0]["users"][0]
        self.assertEqual(person["groupDns"], [group])
        self.assertEqual(person["groups"], ["Ofis"])
