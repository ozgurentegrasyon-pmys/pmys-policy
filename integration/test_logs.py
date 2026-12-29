from datetime import timedelta

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now

from client.models import Client, ClientLog
from integration.models import AgentTask
from policy.models import Policy, PolicyAssignment, PolicyLog, PolicyType
from user.models import User, Group, Organization


class PolicyHistoryTests(TestCase):
    def setUp(self):
        get_user_model().objects.create_user("pmys-gateway")
        self.client.defaults["HTTP_X_PMYS_INTERNAL"] = settings.PMYS_INTERNAL_TOKEN
        self.person = User.objects.create(username="deneme")
        self.device = Client.objects.create(
            uuid="cihaz", pmys_device_id="merkez", hostname="pardus"
        )
        self.policy = Policy.objects.create(
            name="Örnek kural",
            parameters={"banner_text": "Yetkili kullanıcılar içindir."},
            policy_type=PolicyType.objects.create(name="configure_message_of_the_day"),
        )
        self.team = Group.objects.create(name="Ölçüm Ekip")
        self.org = Organization.objects.create(name="Örnek Şirket")

    def request_result(self, result, success=True):
        return self.client.post(
            "/internal/agent/result",
            {
                "device_id": "merkez",
                "task_id": "abc",
                "success": success,
                "action": "apply_policies",
                "result": result,
            },
            content_type="application/json",
        )

    def logs(self, path, **params):
        response = self.client.get(path, params)
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_removed_targets_and_rules_keep_the_assignment_history(self):
        for item in (self.person, self.team, self.org):
            item.policies.add(self.policy)
            item.policies.add(self.policy)
        self.person.policies.remove(self.policy)
        self.team.policies.clear()
        self.org.policies.remove(self.policy)
        self.assertEqual(PolicyAssignment.objects.count(), 6)
        self.policy.name = "Değişen ad"
        self.policy.save()
        self.person.delete()
        self.policy.delete()
        data = self.logs("/policy/policy_assignments/")
        self.assertEqual(data["count"], 6)
        self.assertEqual(
            {r["target_name"] for r in data["results"]}, {"deneme", "Ölçüm Ekip", "Örnek Şirket"}
        )
        self.assertEqual({r["policy_name"] for r in data["results"]}, {"Örnek kural"})
        self.assertEqual(self.logs("/policy/policy_assignments/", q="olcum")["count"], 2)
        self.assertEqual(self.logs("/policy/policy_assignments/", q="kuruluş")["count"], 2)
        self.assertEqual(
            self.logs("/policy/policy_assignments/", action="policy_removed")["count"], 3
        )

    def test_direct_assignment_creates_a_single_real_link(self):
        path = "/policy/policy_assignments/"
        payload = {
            "policy_id": self.policy.pk,
            "assigned_to_id": self.person.pk,
            "action": "policy_removed",
        }
        response = self.client.post(path, payload, content_type="application/json")
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["action"], "policy_assigned")
        self.assertTrue(self.person.policies.filter(pk=self.policy.pk).exists())
        self.assertEqual(
            self.client.post(path, payload, content_type="application/json").status_code, 400
        )
        self.assertEqual(PolicyAssignment.objects.count(), 1)
        self.assertEqual(
            self.client.delete(path + str(response.json()["id"]) + "/").status_code, 405
        )

    def test_target_api_logs_once(self):
        for scope, pk in (
            ("users", self.person.pk),
            ("groups", self.team.pk),
            ("organizations", self.org.pk),
        ):
            for action in ("add", "add", "remove", "remove"):
                response = self.client.patch(
                    "/policy/targets/",
                    {"targets": {scope: [pk]}, action: [self.policy.pk]},
                    content_type="application/json",
                )
                self.assertEqual(response.status_code, 200)
        self.assertEqual(PolicyAssignment.objects.count(), 6)

    def test_action_and_search_cover_all_pages_and_keep_a_stable_order(self):
        for index in range(103):
            ClientLog.objects.create(
                client=self.device,
                action="logout" if index < 53 else "login",
                details={"users": ["Üye"] if index < 53 else ["diğer"]},
            )
        ClientLog.objects.update(timestamp=now() - timedelta(days=1))
        path = "/client/client_logs/"
        page = self.logs(path)
        self.assertEqual(len(page["results"]), 50)
        self.assertEqual(set(page["actions"]), {"login", "logout"})
        self.assertEqual(self.logs(path, q="uye")["count"], 53)
        first = self.logs(path, action="logout", page=1)
        last = self.logs(path, action="logout", page=2)
        self.assertEqual(first["pages"], 2)
        self.assertEqual(len(last["results"]), 3)
        self.assertGreater(first["results"][-1]["id"], last["results"][0]["id"])
        self.assertEqual(self.logs(path, action="login", q="uye")["count"], 0)
        self.assertEqual(self.logs(path, q="oturum kapatıldı")["count"], 53)

    def test_reverted_policy_is_not_reported_as_applied(self):
        AgentTask.objects.create(
            client=self.device,
            control_id="abc",
            action="apply_policies",
            payload={"policies": {"client": [], "user": []}},
        )
        result = {
            "results": [
                {
                    "policy_type": "configure_message_of_the_day",
                    "policy_id": self.policy.pk,
                    "source": "client",
                    "success": True,
                    "message": "Geri alındı",
                }
            ]
        }
        self.assertEqual(self.request_result(result).status_code, 200)
        self.assertTrue(self.request_result(result).json()["duplicate"])
        row = self.logs("/policy/client_policy_logs/")["results"][0]
        self.assertEqual(row["action"], "policy_reverted")
        self.assertEqual(row["details"]["hostname"], "pardus")
        self.assertEqual(row["details"]["policy_name"], self.policy.name)
        self.assertEqual(PolicyLog.objects.count(), 1)

    def test_unknown_source_is_never_lost_from_both_feeds(self):
        for details in (
            {"username": "deneme"},
            {"client_uuid": "cihaz"},
            {"source": "user"},
            {"source": "client"},
        ):
            PolicyLog.objects.create(action="policy_failed", details=details)
        users = self.logs("/policy/policy_logs/")
        clients = self.logs("/policy/client_policy_logs/")
        self.assertEqual((users["count"], clients["count"]), (2, 2))
        self.assertEqual(len({r["id"] for r in users["results"] + clients["results"]}), 4)

    def test_failed_batch_without_details_is_visible(self):
        AgentTask.objects.create(client=self.device, control_id="abc", action="apply_policies")
        self.assertEqual(self.request_result({}, False).status_code, 200)
        self.assertEqual(self.logs("/policy/client_policy_logs/")["count"], 1)

    def test_invalid_result_does_not_complete_a_task(self):
        task = AgentTask.objects.create(
            client=self.device, control_id="abc", action="apply_policies"
        )
        for data in (
            {"results": [5]},
            {"results": [{"success": "false"}]},
            {"results": "invalid"},
            {"results": None},
        ):
            response = self.request_result(data)
            self.assertEqual(response.status_code, 400)
        task.refresh_from_db()
        self.assertIsNone(task.completed_at)
        self.assertFalse(PolicyLog.objects.exists())

    def test_session_exit_and_nested_sensitive_fields(self):
        self.device.reported_usernames = ["old"]
        self.device.save()
        response = self.client.post(
            "/internal/agent/heartbeat",
            {"device_id": "merkez", "telemetry": {"logged_in_users": []}},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(ClientLog.objects.get().action, "logout")
        ClientLog.objects.create(
            client=self.device, action="online", details={"extra": [{"passwd": "private-value"}]}
        )
        rows = self.logs("/client/client_logs/")["results"]
        self.assertNotIn("private-value", str(rows))
