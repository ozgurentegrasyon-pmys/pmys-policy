from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from rest_framework.exceptions import ValidationError

from . import services
from .exporters import generate_ldif
from .files import read_file
from .utils import b64


class DirectoryTransferTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user(username="pmys-gateway")

    def setUp(self):
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": settings.PMYS_INTERNAL_TOKEN,
            "HTTP_X_PMYS_USER": "operator",
        }
        self.org = {
            "name": "Birim",
            "dn": services.org_dn("Birim"),
            "entryUUID": "org",
            "description": "",
            "groups": [],
            "users": [],
        }
        self.tree = {"organizations": [self.org]}
        self.load = patch("directory.services.load_tree", return_value=self.tree)
        self.load.start()
        self.addCleanup(self.load.stop)

    def post(self, path, data, status=200):
        response = self.client.post(
            "/ldap/api/" + path, data, content_type="application/json", **self.headers
        )
        self.assertEqual(response.status_code, status, response.content[:120])
        return response.json()

    def validate(self, **org):
        return self.post(
            "import/validate/", {"payload": {"organizations": [{"name": "Birim", **org}]}}
        )

    def test_new_account_without_group_does_not_inherit_first_group(self):
        plan = self.validate(groups=[{"cn": "Saha"}], users=[{"uid": "deneme", "isActive": False}])
        self.assertTrue(plan["canApply"])
        self.assertEqual(plan["changes"][1]["groups"], [])
        self.assertEqual(plan["changes"][1]["dn"], services.user_dn("deneme", self.org["dn"]))

    def test_collision_blocks_entire_file(self):
        for users in (
            [{"uid": "one"}, {"uid": "ONE"}],
            [{"uid": "one", "uidNumber": 10001}, {"uid": "two", "uidNumber": 10001}],
            [{"uid": "one", "groups": ["Yok"]}],
        ):
            plan = self.validate(users=users)
            self.assertTrue(plan["blockers"])
            self.assertNotIn("applyToken", plan)

    def test_preview_does_not_expose_password_or_cross_accounts(self):
        plan = self.validate(users=[{"uid": "deneme", "userPassword": "fixture-only"}])
        self.assertNotIn("fixture-only", str(plan))
        self.headers["HTTP_X_PMYS_USER"] = "other"
        self.post("import/apply/", {"applyToken": plan["applyToken"]}, 400)

    def test_stale_plan_cannot_change_directory(self):
        plan = self.validate(groups=[{"cn": "İşletme"}])
        self.org["description"] = "Sonradan güncellendi"
        with patch("directory.services.create_group") as create:
            self.post("import/apply/", {"applyToken": plan["applyToken"]}, 400)
            create.assert_not_called()

    def test_sync_failure_rolls_back_created_group(self):
        plan = self.validate(groups=[{"cn": "İşletme"}])
        group = services.group_dn("İşletme", self.org["dn"])
        with (
            patch("directory.services.create_group", return_value=group),
            patch("directory.services.delete_group") as remove,
            patch("directory.views.full_sync", side_effect=ValidationError("Eşitleme durdu")),
        ):
            self.post("import/apply/", {"applyToken": plan["applyToken"]}, 400)
            remove.assert_called_once_with(group)

    def test_scoped_export_omits_sibling_users_and_groups(self):
        user = {"uid": "deneme", "dn": services.user_dn("deneme", self.org["dn"])}
        self.org["users"] = [
            user,
            {"uid": "other", "dn": services.user_dn("other", self.org["dn"])},
        ]
        response = self.client.get(
            "/ldap/api/export/", {"kind": "user", "dn_b64": b64(user["dn"])}, **self.headers
        )
        self.assertEqual(response.json()["organization"], self.org["dn"])
        self.assertNotIn("other", response.content.decode())

    def test_ldif_multiline_text_and_state_roundtrip(self):
        self.org["description"] = "Çalışma\nGrubu"
        self.org["users"] = [
            {
                "uid": "gokce",
                "givenName": "Gökçe",
                "sn": "Öz",
                "isActive": False,
                "loginShell": "/bin/sh",
                "dn": services.user_dn("gokce", self.org["dn"]),
            }
        ]
        content = generate_ldif(self.tree, "domain", "groupOfNames").encode()
        org = read_file(SimpleUploadedFile("dizin.ldif", content))["organizations"][0]
        self.assertEqual(org["description"], self.org["description"])
        self.assertEqual(org["users"][0]["givenName"], "Gökçe")
        self.assertEqual(org["users"][0]["loginShell"], "/bin/sh")
        self.assertFalse(org["users"][0]["isActive"])

    def test_invalid_files_cannot_be_applied(self):
        for name, body in [
            ("a.json", b"{"),
            ("a.ldif", b"dn: ou=a\nchangetype: delete\n"),
            ("a.ldif", b"dn: ou=a\nmail:< file:///path\n"),
        ]:
            response = self.client.post(
                "/ldap/api/import/validate/",
                {"file": SimpleUploadedFile(name, body)},
                **self.headers,
            )
            self.assertEqual(response.status_code, 400)

    def test_missing_state_invalid_numbers_and_blank_names_are_rejected(self):
        self.post("users/invalid/active/", {}, 400)
        for field in [{"uidNumber": 1.5}, {"gidNumber": -1}, {"isActive": "x"}]:
            self.post(
                "users/", {"organizationDn": self.org["dn"], "user": {"uid": "new", **field}}, 400
            )
        self.post("organizations/", {"name": "  "}, 400)

    def test_group_with_external_member_cannot_be_deleted(self):
        dn = services.group_dn("Deneme", self.org["dn"])
        self.org["groups"] = [
            {"dn": dn, "entryUUID": "group", "members": ["uid=user,ou=other"], "memberUids": []}
        ]
        with patch("directory.services.delete_group") as remove:
            response = self.client.delete(f"/ldap/api/groups/{b64(dn)}/", **self.headers)
            self.assertEqual(response.status_code, 409)
            remove.assert_not_called()
