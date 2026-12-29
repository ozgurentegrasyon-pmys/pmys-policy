from unittest.mock import Mock, patch
from contextlib import nullcontext

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from ldap3.core.exceptions import (
    LDAPBindError,
    LDAPInvalidServerError,
    LDAPSocketOpenError,
    LDAPSocketReceiveError,
)
from ldap3 import Connection, Server, MOCK_SYNC, OFFLINE_SLAPD_2_4

from .ldap_client import LDAPUnavailable, ldap_conn
from . import services


class LDAPAvailabilityTests(TestCase):
    paths = (
        "/ldap/api/tree/",
        "/ldap/api/export/?fmt=json",
        "/ldap/api/next-ids/?orgDn=ou=Example,dc=example,dc=org",
    )

    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user(username="pmys-gateway")

    def setUp(self):
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": settings.PMYS_INTERNAL_TOKEN,
            "HTTP_X_PMYS_USER": "operator",
        }

    def assert_unavailable(self, path):
        response = self.client.get(path, **self.headers)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"detail": LDAPUnavailable.default_detail})
        self.assertNotIn("sensitive-test-credential", response.content.decode())

    @override_settings(AUTH_LDAP_SERVER_URI="")
    @patch("directory.ldap_client.Server")
    def test_missing_configuration_does_not_open_a_connection(self, server):
        for path in self.paths:
            with self.subTest(path=path):
                self.assert_unavailable(path)
        server.assert_not_called()

    @patch("directory.ldap_client.Server")
    @patch("directory.ldap_client.Connection")
    def test_connection_and_bind_failures_are_controlled_without_credentials(
        self, connection, server
    ):
        for failure in (LDAPSocketOpenError, LDAPBindError, LDAPInvalidServerError):
            connection.side_effect = failure("sensitive-test-credential")
            for path in self.paths:
                with self.subTest(error=failure.__name__, path=path):
                    self.assert_unavailable(path)

    @patch("directory.ldap_client.Server")
    @patch("directory.ldap_client.Connection")
    def test_lost_connection_during_reads_is_unavailable_and_released(self, connection, server):
        connection.return_value.search.side_effect = LDAPSocketReceiveError(
            "sensitive-test-credential"
        )
        for path in self.paths:
            with self.subTest(path=path):
                connection.return_value.unbind.reset_mock()
                self.assert_unavailable(path)
                connection.return_value.unbind.assert_called_once_with()

    @patch("directory.views.svc.load_tree")
    def test_available_tree_and_export_preserve_real_results(self, load_tree):
        tree = {
            "domain": "dc=example,dc=org",
            "organizations": [
                {"dn": "ou=Example,dc=example,dc=org", "name": "Example", "users": [], "groups": []}
            ],
        }
        load_tree.return_value = tree
        for path in self.paths[:2]:
            with self.subTest(path=path):
                response = self.client.get(path, **self.headers)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), tree)

    @patch("directory.views.svc.suggest_ids", return_value={"uidNumber": 1001, "gidNumber": 1001})
    def test_available_identifier_suggestion_preserves_result(self, suggest_ids):
        response = self.client.get(self.paths[2], **self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), suggest_ids.return_value)

    @patch("directory.ldap_client.Server")
    @patch("directory.ldap_client.Connection")
    def test_unrelated_query_error_is_not_masked_as_connectivity(self, connection, server):
        with self.assertRaisesRegex(ValueError, "invalid operation"):
            with ldap_conn():
                raise ValueError("invalid operation")
        connection.return_value.unbind.assert_called_once_with()

    def test_missing_identifier_scope_remains_a_validation_error(self):
        response = self.client.get("/ldap/api/next-ids/", **self.headers)
        self.assertEqual(response.status_code, 400)

    def test_user_creation_generates_posix_ids_with_real_ldap_search_validation(self):
        connection = Connection(
            Server("ldap-test", get_info=OFFLINE_SLAPD_2_4), client_strategy=MOCK_SYNC
        )
        connection.bind()
        base = "dc=example,dc=org"
        organization = "ou=Example," + base
        group = "cn=Example," + organization
        connection.strategy.add_entry(
            base, {"objectClass": ["dcObject", "organization"], "dc": "example", "o": "Example"}
        )
        connection.strategy.add_entry(
            organization, {"objectClass": "organizationalUnit", "ou": "Example"}
        )
        connection.strategy.add_entry(
            group, {"objectClass": "groupOfNames", "cn": "Example", "member": "cn=admin," + base}
        )
        with (
            patch("directory.services.BASE_DN", base),
            patch("directory.services.ldap_conn", side_effect=lambda: nullcontext(connection)),
        ):
            user = services.create_user(
                organization, {"uid": "test-user", "givenName": "Test", "sn": "User"}, group
            )
        self.assertIn(user, connection.strategy.entries)
        self.assertEqual(connection.strategy.entries[user]["uidNumber"], [b"10001"])
        self.assertEqual(connection.strategy.entries[user]["gidNumber"], [b"10001"])
        self.assertIn(user.encode(), connection.strategy.entries[group]["member"])


class DirectoryPDFTests(TestCase):
    def test_directory_values_are_printed_as_text(self):
        from .exporters import generate_pdf

        result = generate_pdf(
            {
                "group": {
                    "name": "Arşiv <b> grubu",
                    "description": "A & B",
                    "dn": "cn=arşiv",
                    "members": [],
                }
            },
            "group",
        )
        self.assertTrue(result.read().startswith(b"%PDF-"))


class DirectoryOriginTests(TestCase):
    @patch("directory.sync.load_tree")
    def test_complete_sync_only_retires_known_directory_users_and_memberships(self, load):
        from directory.sync import sync_users
        from user.models import Group, User

        local = User.objects.create(username="local-only")
        manual = Group.objects.create(name="Manual")
        org_dn = "ou=Office,dc=fixture"
        group_dn = "cn=Directory," + org_dn
        user_dn = "uid=directory-only," + group_dn
        load.return_value = {
            "organizations": [
                {
                    "dn": org_dn,
                    "entryUUID": "office-id",
                    "name": "Office",
                    "groups": [
                        {
                            "dn": group_dn,
                            "entryUUID": "group-id",
                            "name": "Directory",
                            "members": [user_dn],
                        }
                    ],
                    "users": [{"dn": user_dn, "uid": "directory-only", "groups": ["Directory"]}],
                }
            ]
        }
        sync_users()
        directory = Group.objects.get(name="Directory")
        account = User.objects.get(username="directory-only")
        manual.users.add(account)
        load.side_effect = LDAPUnavailable()
        with self.assertRaises(LDAPUnavailable):
            sync_users()
        account.refresh_from_db()
        self.assertTrue(account.is_active)
        load.side_effect = None
        load.return_value["organizations"][0]["users"] = []
        sync_users()
        account.refresh_from_db()
        local.refresh_from_db()
        self.assertFalse(account.is_active)
        self.assertTrue(local.is_active)
        self.assertTrue(manual.users.filter(pk=account.pk).exists())
        self.assertFalse(directory.users.filter(pk=account.pk).exists())

    @patch("directory.services.remove_membership")
    @patch("directory.services.ldap_conn")
    def test_rejected_delete_restores_the_completed_membership_changes(self, connection, remove):
        c = Mock()
        connection.side_effect = lambda: nullcontext(c)
        person = Mock()
        person.__getitem__ = Mock(return_value=Mock(value="test-user"))
        group = Mock(entry_dn="cn=team,dc=example")

        def search(base, *args, **kwargs):
            c.entries = [group] if base == services.org_container_base() else [person]
            c.result = {"result": 0}

        c.search.side_effect = search
        c.delete.return_value = False
        restore = {"member": [(services.ADD, ["uid=test-user,dc=example"])]}
        remove.return_value = restore
        with self.assertRaises(ValueError):
            services.delete_user("uid=test-user,dc=example")
        c.modify.assert_called_once_with(group.entry_dn, restore)
