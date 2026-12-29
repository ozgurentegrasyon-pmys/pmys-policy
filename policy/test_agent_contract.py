from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase

from client.models import Client
from integration.models import AgentTask
from integration.tasks import desired_policies, dispatch
from policy.models import Policy, PolicyType
from policy.serializers import PolicySerializer


class AgentContractTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user("pmys-gateway")
        cls.device = Client.objects.create(uuid="qa", pmys_device_id="qa")
        cls.kind = PolicyType.objects.create(name="apply_screensaver_timeout")
        cls.rule = Policy.objects.create(
            name="Ekran", policy_type=cls.kind, parameters={"minute": "10"}
        )

    def setUp(self):
        self.client.defaults.update(HTTP_X_PMYS_INTERNAL=settings.PMYS_INTERNAL_TOKEN)
        self.url = f"/client/clients/{self.device.pk}/"

    def test_invalid_minutes_fail_without_overwriting_the_last_assignment(self):
        url = f"/policy/policies/{self.rule.pk}/"
        for minute in [0, 1441, 999999]:
            with self.subTest(minute=minute):
                result = self.client.patch(
                    url, {"parameters": {"minute": minute}}, content_type="application/json"
                )
                self.assertEqual(result.status_code, 400)
                self.rule.refresh_from_db()
                self.assertEqual(self.rule.parameters, {"minute": "10"})
        for minute in [1, 1440]:
            result = self.client.patch(
                url, {"parameters": {"minute": minute}}, content_type="application/json"
            )
            self.assertEqual(result.status_code, 200)

    def test_parameter_contract_applies_before_new_policy_is_saved(self):
        for kind, invalid, valid in [
            ("apply_min_password_length", {"minlen": "7"}, {"minlen": "12"}),
            ("apply_sshd_maxsessions", {"maxsessions": 101}, {"maxsessions": 8}),
            ("apply_sshd_loglevel", {"level": "DEBUG"}, {"level": "INFO"}),
            ("check_required_software", {"required": [""]}, {"required": ["htop"]}),
            ("apply_auto_lock_screen", {"minute": "8", "unused": 1}, {"minute": "8"}),
        ]:
            with self.subTest(kind=kind):
                info = PolicyType.objects.create(name=kind)
                values = {"name": kind, "policy_type": info.pk, "parameters": invalid}
                result = self.client.post(
                    "/policy/policies/", values, content_type="application/json"
                )
                self.assertEqual(result.status_code, 400)
                self.assertFalse(Policy.objects.filter(policy_type=info).exists())
                values["parameters"] = valid
                result = self.client.post(
                    "/policy/policies/", values, content_type="application/json"
                )
                self.assertEqual(result.status_code, 201)
                self.assertEqual(result.json()["parameters"], valid)

    def test_existing_invalid_configuration_is_flagged_and_cannot_be_assigned(self):
        self.rule.parameters = {"minute": "0"}
        self.rule.save()
        self.assertTrue(PolicySerializer(self.rule).data["assignment_warning"])
        data = {"policy_ids": [self.rule.pk]}
        self.assertEqual(
            self.client.patch(self.url, data, content_type="application/json").status_code, 400
        )
        self.assertFalse(self.device.policies.exists())

    def test_client_update_returns_the_current_task_status_and_id(self):
        task = AgentTask.objects.create(
            client=self.device, action="apply_policies", status="failed", payload={}
        )
        response = self.client.patch(
            self.url, {"description": "Deneme"}, content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["policy_status"], "failed")
        self.assertEqual(response.json()["policy_task_id"], str(task.pk))

    def test_saved_incompatible_job_is_excluded_until_the_parameter_is_repaired(self):
        self.device.policies.add(self.rule)
        pending = desired_policies(self.device)
        pending["policies"]["client"][0]["parameters"] = {"minute": "0"}
        task = AgentTask.objects.create(
            client=self.device, action="apply_policies", payload=pending
        )
        Policy.objects.filter(pk=self.rule.pk).update(parameters={"minute": "0"})
        rejected = set()
        self.assertEqual(desired_policies(self.device, rejected)["policies"]["client"], [])
        self.assertEqual(rejected, {self.rule.pk})
        with patch("integration.tasks.requests.post") as sender:
            dispatch(task.pk)
            sender.assert_not_called()
        task.refresh_from_db()
        self.assertEqual(task.status, "failed")
        Policy.objects.filter(pk=self.rule.pk).update(parameters={"minute": "15"})
        self.assertEqual(desired_policies(self.device)["policies"]["client"][0]["id"], self.rule.pk)
