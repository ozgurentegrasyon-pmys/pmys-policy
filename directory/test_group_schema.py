from unittest.mock import patch

from django.test import SimpleTestCase
from ldap3 import Connection, MOCK_SYNC, OFFLINE_SLAPD_2_4, Server

from . import services
from .exporters import generate_ldif
from .write import DirectoryConflict


class GroupSchemaTests(SimpleTestCase):
    def setUp(self):
        self.enterContext(patch.object(services, "GROUP_SCHEMA", "both"))
        self.enterContext(patch.object(services, "_next_number", return_value=10450))
        self.ldap = self.enterContext(
            patch.object(services, "ldap_conn")
        ).return_value.__enter__.return_value
        self.org = services.org_dn("Birim")

    def test_supported_schema_requests_both_group_classes(self):
        services.create_group(self.org, "Ofis")
        attrs = self.ldap.add.call_args.kwargs["attributes"]
        self.assertEqual(attrs["objectClass"], ["top", "groupOfNames", "posixGroup"])
        self.assertEqual(attrs["gidNumber"], "10450")
        self.assertTrue(attrs["member"])

    def test_incompatible_structural_classes_are_reported_without_changing_schema(self):
        self.ldap.add.return_value = False
        self.ldap.result = {
            "result": 65,
            "message": "invalid structural object class chain (groupOfNames/posixGroup)",
        }
        with self.assertRaisesMessage(DirectoryConflict, "groupOfNames ve posixGroup"):
            services.create_group(self.org, "Ofis")
        self.ldap.add.assert_called_once()

    def test_other_object_class_errors_are_not_treated_as_an_incompatible_schema(self):
        self.ldap.add.return_value = False
        self.ldap.result = {"result": 65, "message": "required attribute missing"}
        with self.assertRaises(ValueError):
            services.create_group(self.org, "Ofis")
        self.ldap.add.assert_called_once()

    def test_export_uses_the_class_of_each_group_in_the_mixed_tree(self):
        connection = Connection(
            Server("ldap-test", get_info=OFFLINE_SLAPD_2_4), client_strategy=MOCK_SYNC
        )
        connection.bind()
        base = "dc=example,dc=org"
        org = "ou=Office," + base
        connection.strategy.add_entry(
            base, {"objectClass": ["dcObject", "organization"], "o": "Example"}
        )
        connection.strategy.add_entry(org, {"objectClass": "organizationalUnit", "ou": "Office"})
        connection.strategy.add_entry(
            "cn=Ad," + org,
            {"objectClass": "groupOfNames", "cn": "Ad", "member": "cn=admin," + base},
        )
        connection.strategy.add_entry(
            "cn=Numara," + org, {"objectClass": "posixGroup", "cn": "Numara", "gidNumber": "10450"}
        )
        with (
            patch.object(services, "org_container_base", return_value=base),
            patch.object(services, "ldap_conn") as lookup,
        ):
            lookup.return_value.__enter__.return_value = connection
            groups = services.load_tree()["organizations"][0]["groups"]
        self.assertEqual(len(groups), 2)
        for group in groups:
            content = generate_ldif({"group": group}, "group", "both")
            self.assertEqual("objectClass: groupOfNames" in content, group["name"] == "Ad")
            self.assertEqual("objectClass: posixGroup" in content, group["name"] == "Numara")
