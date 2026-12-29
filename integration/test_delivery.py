from datetime import datetime, timezone
from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now

from client.models import Client, ClientLog
from integration.models import AgentTask
from integration.tasks import dispatch, sync_policies
from policy.models import Policy, PolicyLog, PolicyType
from policy.parameters import revision


class DeliveryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user("pmys-gateway")
        cls.device = Client.objects.create(uuid="test", pmys_device_id="test", hostname="pardus")
        cls.kind = PolicyType.objects.create(name="apply_auto_lock_screen")
        cls.rule = Policy.objects.create(
            name="Ekran kilidi", policy_type=cls.kind, parameters={"minute": 5}
        )

    def setUp(self):
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL=settings.PMYS_INTERNAL_TOKEN)
        self.uri = f"/client/clients/{self.device.pk}/"

    def submit(self):
        self.device.policies.add(self.rule)
        return sync_policies(self.device)

    def result(self, task, data, **changes):
        task.control_id = "job"
        task.status = "queued"
        task.save()
        body = {
            "device_id": "test",
            "task_id": "job",
            "action": "apply_policies",
            "success": True,
            "status": "succeeded",
            "result": data,
        }
        return self.client.post(
            "/internal/agent/result", {**body, **changes}, content_type="application/json"
        )

    @patch("integration.tasks.requests.post")
    def test_invalid_dispatch_receipt_stays_pending(self, post):
        task = self.submit()
        for receipt in (
            [],
            None,
            {"id": None},
            {"id": " "},
            {"id": True},
            {"id": "x" * 129},
            {"id": "a\nb"},
        ):
            with self.subTest(receipt=receipt):
                post.return_value.json.return_value = receipt
                dispatch(task.id)
                task.refresh_from_db()
                self.assertEqual(task.status, "pending")
                self.assertIsNone(task.control_id)
                self.assertTrue(task.error)
        post.return_value.json.return_value = {"id": "job"}
        dispatch(task.id)
        task.refresh_from_db()
        self.assertEqual(task.status, "queued")
        self.assertEqual(task.control_id, "job")
        self.assertEqual(task.error, "")

    def test_incomplete_reply_cannot_confirm_all_assignments(self):
        task = self.submit()
        response = self.result(task, {"success": True, "results": []})
        self.assertEqual(response.status_code, 200)
        task.refresh_from_db()
        self.assertEqual(task.status, "failed")
        entry = PolicyLog.objects.get()
        self.assertEqual(entry.details["policy_id"], self.rule.pk)
        self.assertEqual(entry.action, "policy_failed")

    def test_invalid_result_flags_and_ids_do_not_finish_task(self):
        task = self.submit()
        for data, changes in [
            ({"success": "false"}, {}),
            ({"ok": 0}, {}),
            ({}, {"status": "failed"}),
            ({"results": [{"success": True, "policy_id": -5}]}, {}),
            ({"pmys_task_id": ["test"]}, {"task_id": "unknown"}),
            ({"pmys_task_id": str(task.pk)}, {"task_id": None}),
        ]:
            with self.subTest(data=data):
                self.assertEqual(self.result(task, data, **changes).status_code, 400)
                task.refresh_from_db()
                self.assertIsNone(task.completed_at)

    def test_heartbeat_rejects_invalid_values_without_changing_sessions(self):
        for payload in (
            {"device_id": " test "},
            {"device_id": "x\x00"},
            {"device_id": "test", "inventory": {"hostname": "x\x00"}},
            {"device_id": "test", "telemetry": {"logged_in_users": ["  "]}},
        ):
            with self.subTest(payload=payload):
                r = self.client.post(
                    "/internal/agent/heartbeat", payload, content_type="application/json"
                )
                self.assertEqual(r.status_code, 400)
        self.device.refresh_from_db()
        self.assertIsNone(self.device.reported_usernames)
        self.assertEqual(Client.objects.count(), 1)

    def test_policy_changed_since_selection_cannot_be_assigned(self):
        payload = {
            "expected_policy_ids": [],
            "policy_ids": [self.rule.pk],
            "expected_revisions": {str(self.rule.pk): revision(self.rule)},
        }
        self.rule.parameters = {"minute": 11}
        self.rule.save()
        self.assertEqual(
            self.client.patch(self.uri, payload, content_type="application/json").status_code, 409
        )
        self.assertFalse(self.device.policies.exists())
        payload["expected_revisions"][str(self.rule.pk)] = revision(self.rule)
        self.assertEqual(
            self.client.patch(self.uri, payload, content_type="application/json").status_code, 200
        )
        self.assertTrue(self.device.policies.exists())

    def test_invalid_policy_numbers_do_not_change_the_client(self):
        for value in (True, 1.0, 2**64, 0, -1):
            with self.subTest(value=value):
                response = self.client.patch(
                    self.uri, {"policy_ids": [value]}, content_type="application/json"
                )
                self.assertEqual(response.status_code, 400)
        self.assertFalse(self.device.policies.exists())

    def test_only_the_latest_failure_can_be_retried_once(self):
        task = self.submit()
        task.status = "failed"
        task.completed_at = now()
        task.save()
        snapshot = self.client.get(self.uri).json()
        self.assertEqual(snapshot["policy_status"], "failed")
        self.assertEqual(snapshot["policy_task_id"], str(task.pk))
        self.assertEqual(sync_policies(self.device).pk, task.pk)
        path = self.uri + "retry-policies/"
        for expected in ("bad", str(task.pk), str(task.pk)):
            code = 409 if expected == "bad" or AgentTask.objects.count() > 1 else 202
            r = self.client.post(path, {"task_id": expected}, content_type="application/json")
            self.assertEqual(r.status_code, code)
        self.assertEqual(AgentTask.objects.count(), 2)
        self.assertEqual(AgentTask.objects.first().status, "pending")
        self.assertEqual(AgentTask.objects.first().fingerprint, task.fingerprint)

    def test_retry_cannot_reapply_a_policy_removed_since_failure(self):
        task = self.submit()
        task.status = "failed"
        task.completed_at = now()
        task.save()
        self.device.policies.clear()
        r = self.client.post(
            self.uri + "retry-policies/", {"task_id": str(task.pk)}, content_type="application/json"
        )
        self.assertEqual(r.status_code, 409)
        self.assertEqual(AgentTask.objects.count(), 1)

    def test_log_search_uses_calendar_day_and_time_on_screen(self):
        record = ClientLog.objects.create(client=self.device, action="login")
        ClientLog.objects.filter(pk=record.pk).update(
            timestamp=datetime(2026, 12, 28, 21, 12, tzinfo=timezone.utc)
        )
        for text, expected in (("29.12.2026 00:12", 1), ("28.12.2026", 0), ("00:12", 1)):
            with self.subTest(text=text):
                response = self.client.get(
                    "/client/client_logs/", {"q": text, "tz": "Europe/Istanbul"}
                )
                self.assertEqual(response.json()["count"], expected)
        self.assertEqual(
            self.client.get("/client/client_logs/", {"q": "12:34", "tz": "Bad/Zone"}).status_code,
            400,
        )

    def test_remove_an_absent_policy_does_not_write_a_false_log(self):
        self.device.policies.remove(self.rule)
        self.device.policies.clear()
        self.assertFalse(ClientLog.objects.exists())

    def test_reverse_and_clear_preserve_names_in_client_history(self):
        self.rule.clients.add(self.device)
        self.device.policies.clear()
        self.assertEqual(
            list(ClientLog.objects.order_by("pk").values_list("action", flat=True)),
            ["policy_assigned", "policy_removed"],
        )
        for row in ClientLog.objects.all():
            self.assertEqual(row.details["policy_name"], self.rule.name)

    def test_capability_mismatch_cannot_be_assigned_to_a_device(self):
        heartbeat = {"device_id": "test", "telemetry": {"supported_policy_types": ["other"]}}
        self.assertEqual(
            self.client.post(
                "/internal/agent/heartbeat", heartbeat, content_type="application/json"
            ).status_code,
            200,
        )
        r = self.client.patch(
            self.uri, {"policy_ids": [self.rule.pk]}, content_type="application/json"
        )
        self.assertEqual(r.status_code, 400)
        self.assertFalse(self.device.policies.exists())
        self.assertEqual(self.client.get(self.uri).json()["supported_policy_types"], ["other"])
        for value in (None, ["name", 1], "wrong", [" "], ["x"] * 513):
            heartbeat["telemetry"]["supported_policy_types"] = value
            self.assertEqual(
                self.client.post(
                    "/internal/agent/heartbeat", heartbeat, content_type="application/json"
                ).status_code,
                400,
            )

    def test_inherited_unsupported_policies_stay_assigned_until_supported(self):
        from user.models import User
        from integration.tasks import desired_policies

        user = User.objects.create(username="deneme")
        user.policies.add(self.rule)
        telemetry = {"logged_in_users": ["deneme"], "supported_policy_types": ["other"]}
        for expected in [[], [], [self.rule.pk]]:
            data = {"device_id": "test", "telemetry": telemetry}
            self.assertEqual(
                self.client.post(
                    "/internal/agent/heartbeat", data, content_type="application/json"
                ).status_code,
                200,
            )
            self.device.refresh_from_db()
            rows = desired_policies(self.device)["policies"]["user"]
            self.assertEqual([r["id"] for r in rows], expected)
            self.assertEqual(self.device.excluded_policy_ids, [] if expected else [self.rule.pk])
            self.assertTrue(user.policies.filter(pk=self.rule.pk).exists())
            if "supported_policy_types" in telemetry:
                telemetry = {}
            else:
                telemetry = {"supported_policy_types": [self.kind.name]}

    def test_late_receipt_for_another_action_is_not_a_duplicate(self):
        task = self.submit()
        task.control_id = "job"
        task.status = "completed"
        task.completed_at = now()
        task.save()
        payload = {
            "device_id": "test",
            "task_id": "job",
            "action": "set_local_admin_password",
            "success": True,
            "result": {},
        }
        response = self.client.post(
            "/internal/agent/result", payload, content_type="application/json"
        )
        self.assertEqual(response.status_code, 409)
        self.assertFalse(PolicyLog.objects.exists())

    def test_cancelled_and_invalid_payloads_cannot_confirm_delivery(self):
        task = self.submit()
        for report, changes in [
            ({"cancelled": True}, {}),
            ({"cancelled": "false"}, {}),
            ({"success": False}, {}),
            ({}, {"error": []}),
            ({}, {"error": False}),
        ]:
            with self.subTest(report=report, changes=changes):
                self.assertEqual(self.result(task, report, **changes).status_code, 400)
                task.refresh_from_db()
                self.assertIsNone(task.completed_at)
