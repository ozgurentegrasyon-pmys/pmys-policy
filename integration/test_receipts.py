from secrets import token_urlsafe
from unittest.mock import patch

from cryptography.fernet import Fernet
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone

from client.models import Client
from integration.models import AgentTask
from laps import services, utils
from laps.models import LapsAccessLog, LapsSecret, LapsSecretHistory
from policy.models import PolicyLog


class TaskReceiptTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user("pmys-gateway")
        cls.device = Client.objects.create(uuid="masa", pmys_device_id="endpoint")

    def setUp(self):
        self.client.defaults["HTTP_X_PMYS_INTERNAL"] = settings.PMYS_INTERNAL_TOKEN
        self.enterContext(patch.object(utils, "_F", Fernet(Fernet.generate_key())))

    def post(self, task, body, **kwargs):
        data = {
            "device_id": "endpoint",
            "task_id": "control",
            "action": task.action,
            "success": True,
            "result": body,
            **kwargs,
        }
        return self.client.post("/internal/agent/result", data, content_type="application/json")

    def policy_task(self, **kwargs):
        return AgentTask.objects.create(
            client=self.device, action="apply_policies", control_id="control", **kwargs
        )

    def test_identical_reply_survives_reordered_json_and_optional_success_status(self):
        task = self.policy_task()
        entry = {"policy_id": 1, "source": "client", "success": True}
        self.assertEqual(self.post(task, {"results": [entry]}).status_code, 200)
        self.assertTrue(
            self.post(
                task, {"results": [dict(reversed(entry.items()))]}, status="succeeded", error=""
            ).json()["duplicate"]
        )
        self.assertEqual(PolicyLog.objects.count(), 1)

    def test_different_result_or_failure_does_not_rewrite_policy_history(self):
        task = self.policy_task()
        body = {"results": [{"success": True, "source": "client", "policy_id": 1}]}
        self.assertEqual(self.post(task, body).status_code, 200)
        for data, changes in [
            ({"results": []}, {}),
            (body, {"success": False, "status": "failed"}),
            (body, {"error": "geç kaldı"}),
        ]:
            with self.subTest(changes=changes):
                self.assertEqual(self.post(task, data, **changes).status_code, 409)
        task.refresh_from_db()
        self.assertEqual(task.status, "completed")
        self.assertEqual(task.result, body)
        self.assertEqual(PolicyLog.objects.count(), 1)

    def test_changed_secret_is_a_conflict_even_when_both_results_are_redacted(self):
        task = services.rotate_now(self.device.pk)
        secret = token_urlsafe()
        body = {"pmys_task_id": str(task.pk), "account": "Administrator", "password": secret}
        self.assertEqual(self.post(task, body).status_code, 200)
        self.assertTrue(self.post(task, body).json()["duplicate"])
        changed = self.post(task, {**body, "password": token_urlsafe()})
        self.assertEqual(changed.status_code, 409)
        task.refresh_from_db()
        self.assertNotIn("password", task.result)
        self.assertNotIn(secret, str(task.__dict__))
        self.assertNotIn(secret, str(changed.content))
        self.assertEqual(utils.dec(LapsSecret.objects.get().password_encrypted), secret)
        self.assertFalse(LapsSecretHistory.objects.exists())
        self.assertEqual(LapsAccessLog.objects.filter(action="report").count(), 1)

    def test_failure_and_cancellation_are_distinct_receipts(self):
        task = self.policy_task()
        self.assertEqual(self.post(task, {}, status="cancelled", success=False).status_code, 200)
        self.assertTrue(self.post(task, {}, status="cancelled", success=False).json()["duplicate"])
        self.assertEqual(self.post(task, {}, status="failed", success=False).status_code, 409)
        self.assertEqual(PolicyLog.objects.count(), 1)

    def test_finished_legacy_rows_remain_idempotent(self):
        task = self.policy_task(status="completed", completed_at=timezone.now())
        self.assertTrue(self.post(task, {"results": []}).json()["duplicate"])
        self.assertFalse(PolicyLog.objects.exists())
        self.assertEqual(self.post(task, {}, action="other").status_code, 409)

    def test_key_rotation_with_previous_key_accepts_the_same_report(self):
        task = self.policy_task()
        body = {"results": []}
        self.assertEqual(self.post(task, body).status_code, 200)
        with override_settings(
            SECRET_KEY=token_urlsafe(), SECRET_KEY_FALLBACKS=[settings.SECRET_KEY]
        ):
            self.assertTrue(self.post(task, body).json()["duplicate"])
            self.assertEqual(self.post(task, {"different": True}).status_code, 409)
