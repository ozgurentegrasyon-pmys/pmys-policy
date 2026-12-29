import json
from unittest.mock import Mock, patch

from cryptography.fernet import Fernet
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase

from client.models import Client
from integration.models import AgentTask
from integration.tasks import sync_policies
from laps.models import LapsPolicy, LapsSecret, LapsSecretHistory
from laps.services import rotate_now
from laps.utils import dec, enc
from policy.models import Policy, PolicyType
from policy.capabilities import SUPPORTED
from user.models import User


class PolicyIntegrationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("bootstrap_policy", verbosity=0)

    def setUp(self):
        import laps.utils

        laps.utils._F = Fernet(Fernet.generate_key())
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": settings.PMYS_INTERNAL_TOKEN,
            "HTTP_X_PMYS_USER": "operator",
        }
        self.device = Client.objects.create(
            uuid="device-1", pmys_device_id="device-1", hostname="pardus"
        )

    def post(self, path, body):
        return self.client.post(
            path, data=json.dumps(body), content_type="application/json", **self.headers
        )

    def test_gateway_rejects_unauthenticated_legacy_and_internal_requests(self):
        self.assertEqual(self.client.get("/laps/api/clients/").status_code, 403)
        self.assertEqual(self.client.post("/internal/agent/heartbeat").status_code, 403)
        self.assertEqual(
            self.client.get("/policy/policies/", HTTP_X_PMYS_INTERNAL="incorrect").status_code, 403
        )
        self.assertEqual(self.client.get("/policy/policies/", **self.headers).status_code, 200)

    def test_local_session_names_do_not_register_directory_users(self):
        person = User.objects.create(username="member")
        known = User.objects.create(username="disabled", is_active=False)
        url = "/internal/agent/heartbeat"
        data = {
            "device_id": "device-1",
            "inventory": {"users": ["root", "disabled", "member", "member"]},
        }
        self.assertEqual(self.post(url, data).status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(self.device.reported_usernames, ["disabled", "member", "root"])
        self.assertEqual(set(self.device.users_logged_in.all()), {person, known})
        self.assertEqual(User.objects.count(), 2)
        self.assertEqual(
            self.post(url, {"device_id": "device-1", "telemetry": {}}).status_code, 200
        )
        self.assertEqual(set(self.device.users_logged_in.all()), {person, known})
        for names in ("member", None, [None], ["m" * 151], ["member"] * 513):
            self.assertEqual(
                self.post(
                    url,
                    {"device_id": "device-1", "telemetry": {"logged_in_users": names}},
                ).status_code,
                400,
            )
        self.assertEqual(set(self.device.users_logged_in.all()), {person, known})
        data["telemetry"] = {"logged_in_users": []}
        self.assertEqual(self.post(url, data).status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(self.device.reported_usernames, [])
        self.assertFalse(self.device.users_logged_in.exists())
        self.assertEqual(User.objects.count(), 2)

    def test_directory_rename_does_not_retarget_a_previous_session(self):
        from integration.tasks import desired_policies

        person = User.objects.create(username="member")
        person.policies.add(Policy.objects.first())
        url = "/internal/agent/heartbeat"
        data = {"device_id": "device-1", "telemetry": {"logged_in_users": ["member"]}}
        self.assertEqual(self.post(url, data).status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(desired_policies(self.device)["policies"]["user"][0]["username"], "member")
        person.username = "new-name"
        person.save()
        self.assertEqual(desired_policies(self.device)["policies"]["user"], [])
        self.assertEqual(self.post(url, data).status_code, 200)
        self.assertFalse(self.device.users_logged_in.exists())
        data["telemetry"]["logged_in_users"] = ["new-name"]
        self.assertEqual(self.post(url, data).status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(
            desired_policies(self.device)["policies"]["user"][0]["username"], "new-name"
        )

    def test_initial_seed_is_idempotent_and_complete(self):
        self.assertEqual(PolicyType.objects.count(), 128)
        self.assertEqual(Policy.objects.count(), 158)
        policy = Policy.objects.first()
        account = get_user_model().objects.get(username="pmys-gateway")
        password = account.password
        self.assertFalse(account.has_usable_password())
        policy.description = "Local edit"
        policy.save()
        call_command("bootstrap_policy", verbosity=0)
        policy.refresh_from_db()
        account.refresh_from_db()
        self.assertEqual(account.password, password)
        self.assertEqual(policy.description, "Local edit")
        self.assertEqual(Policy.objects.count(), 158)

    def test_summary_counts_all_records_and_requires_gateway(self):
        Client.objects.bulk_create(
            [Client(uuid=f"summary-{index}", is_active=False) for index in range(55)]
        )
        User.objects.create(username="active-summary-user", is_active=True)
        User.objects.create(username="inactive-summary-user", is_active=False)
        self.assertEqual(self.client.get("/internal/summary").status_code, 403)
        response = self.client.get("/internal/summary", **self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"clients": 56, "active_clients": 1, "users": 2, "active_users": 1, "policies": 158},
        )
        self.assertEqual(self.post("/internal/summary", {}).status_code, 405)

    def test_heartbeat_upserts_identity_without_automatic_policy_task(self):
        User.objects.create(username="alice")
        data = {
            "device_id": "device-1",
            "inventory": {"hostname": "renamed", "mac_address": "AA:BB:CC:DD:EE:FF"},
            "telemetry": {"logged_in_users": ["alice"]},
        }
        self.assertEqual(self.post("/internal/agent/heartbeat", data).status_code, 200)
        self.assertEqual(self.post("/internal/agent/heartbeat", data).status_code, 200)
        self.device.refresh_from_db()
        self.assertEqual(Client.objects.count(), 1)
        self.assertEqual(self.device.hostname, "renamed")
        self.assertEqual(self.device.mac_address, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(self.device.users_logged_in.get().username, "alice")
        self.assertFalse(AgentTask.objects.exists())

    def test_device_with_colliding_legacy_uuid_keeps_its_own_history(self):
        legacy = Client.objects.create(
            uuid="central-identifier", hostname="ortak", mac_address="aa:bb:cc:dd:ee:11"
        )
        legacy.policies.add(Policy.objects.first())
        data = {
            "device_id": "central-identifier",
            "inventory": {"hostname": "ortak", "mac_address": legacy.mac_address},
        }
        self.assertEqual(self.post("/internal/agent/heartbeat", data).status_code, 200)
        active = Client.objects.get(pmys_device_id=data["device_id"])
        self.assertNotEqual(active.uuid, legacy.uuid)
        self.assertFalse(active.policies.exists())
        data["inventory"]["hostname"] = "yenilenen"
        self.assertEqual(self.post("/internal/agent/heartbeat", data).status_code, 200)
        self.assertEqual(Client.objects.get(pmys_device_id=data["device_id"]).pk, active.pk)
        data["device_id"] = "second-identifier"
        self.assertEqual(self.post("/internal/agent/heartbeat", data).status_code, 200)
        self.assertEqual(Client.objects.filter(hostname="yenilenen").count(), 2)
        self.assertIsNone(Client.objects.get(pk=legacy.pk).pmys_device_id)
        self.assertFalse(AgentTask.objects.exists())

    def test_module_can_edit_its_assignment_but_not_identity_or_agent_sessions(self):
        path = f"/client/clients/{self.device.pk}/"
        for field, value in (
            ("pmys_device_id", "other-id"),
            ("users_logged_in", []),
            ("uuid", "other-id"),
        ):
            with self.subTest(field=field):
                self.assertEqual(
                    self.client.patch(
                        path, {field: value}, content_type="application/json", **self.headers
                    ).status_code,
                    400,
                )
        self.assertEqual(self.client.delete(path, **self.headers).status_code, 405)
        self.assertEqual(self.post("/client/clients/", {"uuid": "manual"}).status_code, 405)
        policy = Policy.objects.filter(policy_type__name="apply_auto_lock_screen").first()
        response = self.client.patch(
            path, {"policy_ids": [policy.pk]}, content_type="application/json", **self.headers
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.device.policies.count(), 1)

    def test_existing_mac_does_not_transfer_legacy_policy_assignments(self):
        legacy = Client.objects.create(uuid="legacy-client-uuid", mac_address="AA:BB:CC:DD:EE:11")
        legacy.policies.add(Policy.objects.first())
        response = self.post(
            "/internal/agent/heartbeat",
            {
                "device_id": "new-central-id",
                "inventory": {"hostname": "legacy", "mac_address": "aa:bb:cc:dd:ee:11"},
                "telemetry": {},
            },
        )
        self.assertEqual(response.status_code, 200)
        legacy.refresh_from_db()
        self.assertIsNone(legacy.pmys_device_id)
        self.assertEqual(legacy.uuid, "legacy-client-uuid")
        self.assertEqual(legacy.policies.count(), 1)
        enrolled = Client.objects.get(pmys_device_id="new-central-id")
        self.assertFalse(enrolled.policies.exists())
        self.assertEqual(Client.objects.count(), 3)

    @patch("integration.tasks.requests.post")
    def test_policy_assignment_targets_central_uuid_and_deduplicates(self, post):
        post.return_value = Mock(status_code=200)
        post.return_value.json.return_value = {"id": "central-policy-task", "status": "pending"}
        with self.captureOnCommitCallbacks(execute=True):
            self.device.policies.add(
                Policy.objects.filter(policy_type__name__in=SUPPORTED).order_by("pk").first()
            )
        task = AgentTask.objects.get()
        self.assertEqual(post.call_args.kwargs["json"]["device_id"], "device-1")
        self.assertEqual(post.call_args.kwargs["json"]["module"], "policy")
        self.assertEqual(post.call_args.kwargs["headers"]["Idempotency-Key"], str(task.pk))
        self.assertEqual(task.control_id, "central-policy-task")
        sync_policies(self.device)
        self.assertEqual(AgentTask.objects.count(), 1)

    def test_rotation_does_not_approve_password_before_agent_success(self):
        LapsPolicy.objects.create(name="Local admins", account_name="pmys-admin")
        task = rotate_now(self.device.pk, "operator")
        self.assertFalse(LapsSecret.objects.exists())
        self.assertNotIn("new_password", task.payload)
        self.assertEqual(rotate_now(self.device.pk).pk, task.pk)

    def result_payload(self, task, success=True):
        return {
            "device_id": "device-1",
            "task_id": "central-" + str(task.pk),
            "action": task.action,
            "success": success,
            "result": {
                "pmys_task_id": str(task.pk),
                "account": "Administrator",
                "password": "new-value-for-test",
                "success": success,
            },
        }

    def test_secret_result_is_committed_once_and_redacted(self):
        task = rotate_now(self.device.pk)
        data = self.result_payload(task)
        self.assertEqual(self.post("/internal/agent/result", data).status_code, 200)
        self.assertEqual(self.post("/internal/agent/result", data).status_code, 200)
        secret = LapsSecret.objects.get()
        self.assertEqual(secret.version, 1)
        self.assertEqual(dec(secret.password_encrypted), "new-value-for-test")
        self.assertFalse(LapsSecretHistory.objects.exists())
        task.refresh_from_db()
        self.assertEqual(task.status, "completed")
        self.assertNotIn("password", task.result)

    def test_failed_rotation_preserves_confirmed_secret(self):
        secret = LapsSecret.objects.create(
            client=self.device,
            account_name="Administrator",
            password_encrypted=enc("previous-value"),
            version=4,
        )
        task = rotate_now(self.device.pk)
        self.assertEqual(
            self.post("/internal/agent/result", self.result_payload(task, False)).status_code, 200
        )
        secret.refresh_from_db()
        self.assertEqual(secret.version, 4)
        self.assertEqual(dec(secret.password_encrypted), "previous-value")
        self.assertFalse(LapsSecretHistory.objects.exists())

    def test_result_from_different_device_cannot_change_secret(self):
        task = rotate_now(self.device.pk)
        data = self.result_payload(task)
        data["device_id"] = "device-2"
        self.assertEqual(self.post("/internal/agent/result", data).status_code, 404)
        self.assertFalse(LapsSecret.objects.exists())

    def test_second_confirmed_rotation_increments_once(self):
        first = rotate_now(self.device.pk)
        self.post("/internal/agent/result", self.result_payload(first))
        second = rotate_now(self.device.pk)
        data = self.result_payload(second)
        self.post("/internal/agent/result", data)
        self.post("/internal/agent/result", data)
        self.assertEqual(LapsSecret.objects.get().version, 2)
        self.assertEqual(LapsSecretHistory.objects.count(), 1)

    def test_rotating_renamed_account_does_not_recreate_original_account(self):
        policy = LapsPolicy.objects.create(
            name="Renamed admin",
            account_name="Administrator",
            rename_admin=True,
            rename_admin_to="localadmin",
        )
        with self.assertRaisesMessage(ValueError, "hesap adını değiştiremiyor"):
            rotate_now(self.device.pk)
        self.assertFalse(AgentTask.objects.exists())
        first = AgentTask.objects.create(
            client=self.device,
            action="set_local_admin_password",
            payload={
                "policy_id": policy.pk,
                "account": "Administrator",
                "rename": {"enabled": True, "new_name": "localadmin"},
            },
        )
        data = self.result_payload(first)
        data["result"]["account"] = "localadmin"
        self.post("/internal/agent/result", data)
        second = rotate_now(self.device.pk)
        self.assertEqual(second.payload["account"], "localadmin")
        self.assertFalse(second.payload["rename"]["enabled"])
