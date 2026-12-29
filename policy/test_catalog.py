import secrets
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase

from client.models import Client
from policy.models import Policy, PolicyType


class CatalogEditingTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user("pmys-gateway")
        cls.device = Client.objects.create(uuid="test-host", hostname="test-host")
        cls.timeout = PolicyType.objects.create(
            name="apply_auto_lock_screen", parameters={"minute": ""}
        )
        cls.rule = Policy.objects.create(
            policy_type=cls.timeout, name="Ekran kilidi", parameters={"minute": "15"}
        )
        cls.device.policies.add(cls.rule)

    def setUp(self):
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": settings.PMYS_INTERNAL_TOKEN,
            "HTTP_X_PMYS_USER": "operator",
        }

    def write(self, method, path, data):
        return getattr(self.client, method)(
            path, data, content_type="application/json", **self.headers
        )

    def test_edit_does_not_overwrite_a_newer_version(self):
        path = f"/policy/policies/{self.rule.pk}/"
        current = self.client.get(path, **self.headers).json()
        change = {"expected_revision": current["revision"], "parameters": {"minute": "25"}}
        self.assertEqual(self.write("patch", path, change).status_code, 200)
        change["parameters"]["minute"] = "27"
        self.assertEqual(self.write("patch", path, change).status_code, 409)
        self.rule.refresh_from_db()
        self.assertEqual(self.rule.parameters["minute"], "25")

    def test_client_write_checks_the_snapshot_in_the_transaction(self):
        path = f"/client/clients/{self.device.pk}/"
        data = {"expected_policy_ids": [], "policy_ids": []}
        self.assertEqual(self.write("patch", path, data).status_code, 409)
        self.assertTrue(self.device.policies.filter(pk=self.rule.pk).exists())
        data["expected_policy_ids"] = [self.rule.pk]
        self.assertEqual(self.write("patch", path, data).status_code, 200)
        self.assertFalse(self.device.policies.exists())

    def test_invalid_minutes_are_rejected_before_assignment(self):
        path = "/policy/policies/"
        data = {"name": "Kilit", "policy_type": self.timeout.pk}
        for value in ({}, [], {"minute": "-1"}, {"minute": "x"}, {"minute": "12.5"}):
            data["parameters"] = value
            self.assertEqual(self.write("post", path, data).status_code, 400)
        data["parameters"] = {"minute": 25}
        result = self.write("post", path, data)
        self.assertEqual(result.status_code, 201)
        self.assertEqual(result.json()["parameters"], {"minute": "25"})

    def test_invalid_ssh_ports_are_rejected(self):
        kind = PolicyType.objects.create(name="apply_ssh_port_change")
        data = {"name": "SSH", "policy_type": kind.pk}
        for port in (0, 22, 65536, "x", ""):
            data["parameters"] = {"Port": port}
            self.assertEqual(self.write("post", "/policy/policies/", data).status_code, 400)
        data["parameters"] = {"Port": "2222"}
        self.assertEqual(self.write("post", "/policy/policies/", data).status_code, 201)

    def test_sensitive_fields_remain_private_in_catalog_and_nested_responses(self):
        old = secrets.token_hex(16)
        template = secrets.token_hex(16)
        kind = PolicyType.objects.create(
            name="apply_root_account_access", parameters={"password": template}
        )
        rule = Policy.objects.create(
            policy_type=kind,
            name="Yerel hesap",
            parameters={"action": "set_password", "password": old},
        )
        self.device.policies.add(rule)
        path = f"/policy/policies/{rule.pk}/"
        for url in (path, f"/policy/policy_types/{kind.pk}/", f"/client/clients/{self.device.pk}/"):
            response = self.client.get(url, **self.headers)
            self.assertEqual(response.status_code, 200)
            self.assertNotIn(old.encode(), response.content)
            self.assertNotIn(template.encode(), response.content)
        details = self.client.get(path, **self.headers).json()
        self.assertIn("password", details["configured_parameters"])
        fresh = self.write(
            "patch", path, {"name": "Yeni hesap", "parameters": details["parameters"]}
        )
        self.assertEqual(fresh.status_code, 200)
        rule.refresh_from_db()
        self.assertEqual(rule.parameters["password"], old)
        new = secrets.token_hex(16)
        update = self.write(
            "patch", path, {"parameters": {"password": new, "action": "set_password"}}
        )
        self.assertEqual(update.status_code, 200)
        self.assertNotIn(new.encode(), update.content)
        rule.refresh_from_db()
        self.assertEqual(rule.parameters["password"], new)
        self.assertEqual(
            self.write("patch", path, {"parameters": {"action": "lock"}}).status_code, 200
        )
        rule.refresh_from_db()
        self.assertNotIn("password", rule.parameters)


class SeedCatalogTests(TestCase):
    fixtures = ["policy_seed"]

    def test_sample_values_cannot_be_deployed(self):
        from policy.serializers import PolicySerializer
        from user.models import Group, Organization, User

        get_user_model().objects.create_user("pmys-gateway")
        headers = {"HTTP_X_PMYS_INTERNAL": settings.PMYS_INTERNAL_TOKEN}
        device = Client.objects.create(uuid="demo")
        targets = [
            ("users", User.objects.create(username="hesap")),
            ("groups", Group.objects.create(name="Grup")),
            ("organizations", Organization.objects.create(name="Kuruluş")),
        ]
        templates = [
            p for p in Policy.objects.all() if PolicySerializer(p).data["assignment_warning"]
        ]
        self.assertEqual(len(templates), 2)
        for template in templates:
            previous = set(device.policies.values_list("pk", flat=True))
            for scope, recipient in targets:
                response = self.client.patch(
                    "/policy/targets/",
                    {"targets": {scope: [recipient.pk]}, "add": [template.pk]},
                    content_type="application/json",
                    **headers,
                )
                self.assertEqual(response.status_code, 400)
                self.assertFalse(recipient.policies.exists())
            response = self.client.patch(
                f"/client/clients/{device.pk}/",
                {"policy_ids": [template.pk]},
                content_type="application/json",
                **headers,
            )
            self.assertEqual(response.status_code, 400)
            self.assertEqual(set(device.policies.values_list("pk", flat=True)), previous)
            parameters = dict(template.parameters)
            if "password" in parameters:
                parameters["password"] = secrets.token_hex(24)
            else:
                parameters["password_hash"] = (
                    "grub.pbkdf2.sha512.10000."
                    + secrets.token_hex(64)
                    + "."
                    + secrets.token_hex(64)
                )
            edit = PolicySerializer(template, data={"parameters": parameters}, partial=True)
            self.assertTrue(edit.is_valid(), edit.errors)
            edit.save()
            self.assertFalse(edit.data["assignment_warning"])
            device.policies.add(template)
            self.assertTrue(device.policies.filter(pk=template.pk).exists())

    def test_catalog_round_trip_preserves_each_parameter(self):
        from policy.serializers import PolicySerializer

        self.assertTrue(Policy.objects.exists())
        for policy in Policy.objects.select_related("policy_type").order_by("pk"):
            with self.subTest(policy_id=policy.pk):
                expected = policy.parameters
                row = PolicySerializer(policy).data
                request = {
                    key: row[key] for key in ("name", "description", "policy_type", "parameters")
                }
                request["expected_revision"] = row["revision"]
                edit = PolicySerializer(policy, data=request)
                self.assertTrue(edit.is_valid(), edit.errors)
                saved = edit.save()
                self.assertTrue(
                    saved.parameters == expected, "Katalog düzenlemesi parametreleri değiştirdi."
                )
