from datetime import timedelta
from secrets import token_urlsafe
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from client.models import Client
from integration.models import AgentTask
from laps import services, utils
from laps.models import LapsAccessLog, LapsPolicy, LapsSecret, LapsSecretHistory


class LapsConsistencyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user(username="pmys-gateway")
        cls.device = Client.objects.create(
            uuid="lab", pmys_device_id="deneme", hostname="Çalışma-İstasyonu"
        )

    def setUp(self):
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL=settings.PMYS_INTERNAL_TOKEN, HTTP_X_PMYS_USER="deneme"
        )
        self.enterContext(patch.object(utils, "_F", Fernet(Fernet.generate_key())))

    def test_previous_release_date_and_expiry_are_independent(self):
        start = timezone.now() - timedelta(days=8)
        LapsSecret.objects.create(
            client=self.device,
            account_name="Administrator",
            version=3,
            last_rotated_at=start,
            password_encrypted=utils.enc(token_urlsafe()),
        )
        task = services.rotate_now(self.device.pk)
        report = {"account": "Administrator", "password": token_urlsafe(), "expires_at": []}
        self.assertTrue(services.accept_secret_result(task, report, True))
        self.assertEqual(LapsSecretHistory.objects.get().rotated_at, start)
        self.assertEqual(LapsSecret.objects.get().version, 4)

    def test_invalid_expiry_does_not_discard_an_acknowledged_change(self):
        task = services.rotate_now(self.device.pk)
        for value in ("2026-02-31T09:00:00Z", 3500, {"status": "unknown"}):
            with self.subTest(value=value):
                report = {
                    "account": "Administrator",
                    "password": token_urlsafe(),
                    "expires_at": value,
                }
                self.assertTrue(services.accept_secret_result(task, report, True))
                current = LapsSecret.objects.get()
                self.assertEqual(current.expires_at, current.last_rotated_at + timedelta(days=30))

    def test_explicit_numeric_uuid_selects_the_right_client(self):
        other = Client.objects.create(uuid=str(self.device.pk), pmys_device_id="second-device")
        self.assertEqual(services._get_client_by_key(str(self.device.pk)), other)
        self.assertEqual(services._get_client_by_key(self.device.pk), self.device)

    def test_pending_rotation_must_match_the_policy_snapshot(self):
        rule = LapsPolicy.objects.create(name="Deneme", length=20)
        task = services.rotate_now(self.device.pk)
        self.assertEqual(services.rotate_now(self.device.pk).pk, task.pk)
        rule.length = 24
        rule.save()
        with self.assertRaises(ValueError):
            services.rotate_now(self.device.pk)
        self.assertEqual(AgentTask.objects.count(), 1)

    def test_stale_update_and_delete_leave_the_current_policy_untouched(self):
        rule = LapsPolicy.objects.create(name="Deneme")
        url = f"/laps/api/policies/{rule.pk}/"
        data = self.client.get(url).json()
        revision = data["revision"]
        saved = self.client.put(url, {**data, "length": 24}, content_type="application/json")
        self.assertEqual(saved.status_code, 200)
        self.assertNotEqual(saved.json()["revision"], revision)
        updated = self.client.patch(
            url, {"revision": revision, "length": 32}, content_type="application/json"
        )
        self.assertEqual(updated.status_code, 409)
        self.assertEqual(self.client.delete(url + "?revision=" + revision).status_code, 409)
        rule.refresh_from_db()
        self.assertEqual(rule.length, 24)
        self.assertEqual(
            self.client.delete(url + "?revision=" + saved.json()["revision"]).status_code, 204
        )

    def test_log_search_matches_turkish_fields_and_the_displayed_action(self):
        LapsAccessLog.objects.create(
            client=self.device,
            action="view",
            requested_by="Özgür",
            reason="Kayıt incelemesi",
            account_snapshot="admin",
            result="ok",
        )
        for query in ("calisma-istasyonu", "OZGUR", "  kayit  ", "görüntüleme", "basarili"):
            with self.subTest(query=query):
                response = self.client.get("/laps/api/logs/", {"q": query})
                self.assertEqual(response.json()["total"], 1)
        self.assertEqual(self.client.get("/laps/api/logs/", {"q": "yenileme"}).json()["total"], 0)

    def test_restricted_policy_cannot_be_removed_from_a_managed_secret(self):
        policy = LapsPolicy.objects.create(name="Gizli", readers=["operator"])
        secret = LapsSecret.objects.create(
            client=self.device, policy=policy, password_encrypted=utils.enc(token_urlsafe())
        )
        path = f"/laps/api/policies/{policy.pk}/"
        self.assertEqual(self.client.delete(path).status_code, 409)
        secret.refresh_from_db()
        self.assertEqual(secret.policy_id, policy.pk)

    def test_rotation_keeps_policy_until_the_task_finishes(self):
        policy = LapsPolicy.objects.create(name="Yenileme")
        task = services.rotate_now(self.device.pk)
        path = f"/laps/api/policies/{policy.pk}/"
        self.assertEqual(self.client.delete(path).status_code, 409)
        task.completed_at = timezone.now()
        task.status = "failed"
        task.save()
        self.assertEqual(self.client.delete(path).status_code, 204)

    def test_log_target_matches_the_client_selected_by_uuid_before_id_or_hostname(self):
        other = Client.objects.create(uuid=str(self.device.pk), pmys_device_id="other")
        named = Client.objects.create(uuid="another", hostname=other.uuid)
        for client in (self.device, other, named):
            LapsAccessLog.objects.create(
                client=client, action="report", requested_by="operator", result="ok"
            )
        for key in (other.uuid, self.device.uuid, self.device.hostname):
            with self.subTest(key=key):
                result = self.client.get("/laps/api/logs/", {"client": key}).json()
                self.assertEqual(result["total"], 1)
                self.assertEqual(
                    result["items"][0]["id"],
                    LapsAccessLog.objects.get(client=services._get_client_by_key(key)).pk,
                )
        self.assertEqual(self.client.get("/laps/api/logs/", {"client": "yok"}).json()["total"], 0)
