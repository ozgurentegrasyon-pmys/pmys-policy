from secrets import token_urlsafe
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from user.models import Organization, User
from . import services
from .ldap_client import LDAPUnavailable
from .sync import full_sync
from .utils import b64


@override_settings(AUTH_LDAP_SERVER_URI="ldap://fixture", AUTH_LDAP_BIND_DN="cn=service")
class DirectoryPasswordTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user(username="pmys-gateway")

    def setUp(self):
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL=settings.PMYS_INTERNAL_TOKEN, HTTP_X_PMYS_USER="operator"
        )
        self.secret = "  " + token_urlsafe() + "Ö "
        self.org = {
            "dn": services.org_dn("Birim"),
            "name": "Birim",
            "entryUUID": "org",
            "groups": [],
            "users": [],
        }
        self.dn = services.user_dn("deniz", self.org["dn"])
        self.entry = {
            "uid": "deniz",
            "dn": self.dn,
            "entryUUID": "person",
            "givenName": "Deniz",
            "sn": "Örnek",
            "mail": "",
            "isActive": True,
            "groups": [],
        }
        tree = {"organizations": [self.org]}
        for path in ("directory.services.load_tree", "directory.sync.load_tree"):
            self.enterContext(patch(path, return_value=tree))
        self.update = self.enterContext(patch("directory.services.update_user"))
        full_sync()

    def existing_account(self):
        self.org["users"].append(self.entry)
        full_sync()
        return f"/user/users/{User.objects.get(username='deniz').pk}/"

    def write(self, method, path, data, status=200):
        response = getattr(self.client, method)(path, data, content_type="application/json")
        self.assertEqual(response.status_code, status)
        self.assertNotIn(self.secret, str(response.json()))
        return response.json()

    def test_new_policy_account_writes_password_only_to_directory(self):
        data = {
            "username": "deniz",
            "organization": Organization.objects.get().pk,
            "userPassword": self.secret,
        }

        def create(*args):
            self.org["users"].append(self.entry)
            return self.dn

        with (
            patch("directory.services.create_user", side_effect=create),
            patch("directory.write.identity", return_value="person"),
        ):
            created = self.write("post", "/user/users/", data, 201)
        self.assertTrue(created["password_set"])
        self.update.assert_called_once_with(self.dn, {"userPassword": self.secret})
        for path in ("/user/users/", f"/user/users/{created['id']}/", "/ldap/api/tree/"):
            record = self.client.get(path).json()
            for key in (self.secret, "userPassword", "password_set"):
                self.assertNotIn(key, str(record))

    def test_duplicate_name_cannot_reset_an_existing_password(self):
        self.existing_account()
        for username in ("deniz", "Deniz"):
            data = {"username": username, "userPassword": self.secret}
            result = self.write("post", "/user/users/", data, 400)
            self.assertEqual(result["username"], ["Bu kullanıcı adı kullanılıyor."])
        self.update.assert_not_called()
        self.assertEqual(User.objects.count(), 1)

    def test_password_only_change_leaves_directory_profile_untouched(self):
        path = self.existing_account()
        self.entry["givenName"] = "Derya"
        result = self.write("patch", path, {"userPassword": self.secret})
        self.update.assert_called_once_with(self.dn, {"userPassword": self.secret})
        self.assertTrue(result["password_set"])
        self.assertEqual(result["first_name"], "Derya")

    def test_ldap_creation_and_reset_acknowledge_the_change(self):
        with patch("directory.services.create_user", return_value=self.dn) as create:
            data = {
                "organizationDn": self.org["dn"],
                "user": {"uid": "deniz", "userPassword": self.secret},
            }
            created = self.write("post", "/ldap/api/users/", data, 201)
        self.assertTrue(created["password_set"])
        self.assertEqual(create.call_args.args[1]["userPassword"], self.secret)
        self.existing_account()
        path = "/ldap/api/users/" + b64(self.dn) + "/"
        result = self.write("put", path, {"userPassword": self.secret})
        self.assertTrue(result["password_set"])
        self.update.assert_called_once_with(self.dn, {"userPassword": self.secret})

    def test_empty_and_invalid_passwords_do_not_reach_ldap(self):
        policy = self.existing_account()
        for method, path in (("patch", policy), ("put", "/ldap/api/users/" + b64(self.dn) + "/")):
            with self.subTest(method=method):
                for data in ({}, {"userPassword": ""}):
                    self.assertNotIn("password_set", self.write(method, path, data))
                for value in ("   ", "a\x00b", "x" * 1025, 321, True, ["abc"]):
                    result = self.write(method, path, {"userPassword": value}, 400)
                    self.assertNotIn("password_set", result)
        self.update.assert_not_called()

    def test_failed_password_write_rolls_back_new_account(self):
        data = {
            "username": "deniz",
            "organization": Organization.objects.get().pk,
            "userPassword": self.secret,
        }
        self.update.side_effect = ValueError(self.secret)
        with (
            patch("directory.services.create_user", return_value=self.dn),
            patch("directory.services.delete_user") as delete,
            patch("directory.write.identity", return_value="person"),
        ):
            result = self.write("post", "/user/users/", data, 400)
        self.assertNotIn("password_set", result)
        self.assertFalse(User.objects.filter(username="deniz").exists())
        delete.assert_called_once_with(self.dn)

    def test_sync_error_or_replaced_account_prevents_password_change(self):
        path = self.existing_account()
        with patch("directory.write.full_sync", side_effect=LDAPUnavailable()):
            self.write("patch", path, {"userPassword": self.secret}, 503)
        self.entry["entryUUID"] = "replacement"
        self.write("patch", path, {"userPassword": self.secret}, 409)
        self.update.assert_not_called()

    @override_settings(AUTH_LDAP_SERVER_URI="", AUTH_LDAP_BIND_DN="")
    def test_local_mode_rejects_password_instead_of_silently_ignoring_it(self):
        data = {"username": "deniz", "userPassword": self.secret}
        self.write("post", "/user/users/", data, 503)
        self.assertFalse(User.objects.exists())
        created = self.write("post", "/user/users/", {**data, "userPassword": ""}, 201)
        self.assertNotIn("password_set", created)
        path = f"/user/users/{created['id']}/"
        self.write("patch", path, {"userPassword": self.secret}, 503)
        self.update.assert_not_called()

    def test_long_username_and_names_survive_directory_round_trip(self):
        from .serializers import ImportUserSerializer

        uid = "u" * 150
        entry = {
            "uid": uid,
            "sn": uid,
            "givenName": "İ" * 150,
            "dn": services.user_dn(uid, self.org["dn"]),
            "entryUUID": "long-name",
            "isActive": True,
            "groups": [],
        }
        serializer = ImportUserSerializer(data=entry)
        self.assertTrue(serializer.is_valid(), serializer.errors)
        for field in ("first_name", "last_name"):
            self.assertGreaterEqual(User._meta.get_field(field).max_length, len(uid))
        self.org["users"].append(entry)
        full_sync()
        user = User.objects.get(username=uid)
        self.assertEqual(user.last_name, uid)
        self.assertEqual(user.first_name, entry["givenName"])
        for field in ("givenName", "sn"):
            serializer = ImportUserSerializer(data={**entry, field: "x" * 151})
            self.assertFalse(serializer.is_valid())
            self.assertIn(field, serializer.errors)

    def test_empty_required_ldap_attributes_use_the_same_defaults_as_creation(self):
        self.existing_account()
        path = "/ldap/api/users/" + b64(self.dn) + "/"
        self.write("put", path, {"sn": "", "homeDirectory": ""})
        changes = self.update.call_args.args[1]
        self.assertEqual(changes["sn"], "deniz")
        self.assertEqual(changes["givenName"], "Deniz")
        self.assertEqual(changes["homeDirectory"], "/home/deniz")
        self.assertNotIn("userPassword", changes)
