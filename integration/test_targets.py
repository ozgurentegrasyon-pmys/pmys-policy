from unittest.mock import Mock, patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase

from client.models import Client
from integration.models import AgentTask
from integration.tasks import desired_policies, dispatch
from policy.models import Policy, PolicyAssignment, PolicyType
from user.models import Group, Organization, User


class TargetPolicyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user("pmys-gateway")
        cls.org = Organization.objects.create(name="Kurum A")
        cls.other_org = Organization.objects.create(name="Kurum B")
        cls.team = Group.objects.create(name="Ekip", organization=cls.org)
        cls.second = Group.objects.create(name="Ekip B", organization=cls.other_org)
        cls.person = User.objects.create(username="ornek", organization=cls.org)
        cls.device = Client.objects.create(uuid="istemci", pmys_device_id="merkez")
        kind = PolicyType.objects.create(name="apply_screensaver_timeout")
        cls.rules = [
            Policy.objects.create(
                name=name, policy_type=kind, parameters={"minutes": i + 1}
            )
            for i, name in enumerate(
                ("Kuruluş", "Grup", "Kişi", "Ortak", "İkinci grup")
            )
        ]

    def setUp(self):
        self.headers = {
            "HTTP_X_PMYS_INTERNAL": settings.PMYS_INTERNAL_TOKEN,
            "HTTP_X_PMYS_USER": "operator",
        }

    def change(self, scope, ids, add=(), remove=(), status=200):
        response = self.client.patch(
            "/policy/targets/",
            {"targets": {scope: ids}, "add": list(add), "remove": list(remove)},
            content_type="application/json",
            **self.headers,
        )
        self.assertEqual(response.status_code, status, response.content)
        return response.json()

    def tree(self):
        response = self.client.get("/policy/targets/", **self.headers)
        self.assertEqual(response.status_code, 200)
        return response.json()

    def heartbeat(self, users):
        response = self.client.post(
            "/internal/agent/heartbeat",
            {"device_id": "merkez", "telemetry": {"logged_in_users": users}},
            content_type="application/json",
            **self.headers,
        )
        self.assertEqual(response.status_code, 200)

    def current(self):
        return [p["id"] for p in desired_policies(self.device)["policies"]["user"]]

    def test_inheritance_survives_changes_and_delivers_one_copy_to_the_agent(self):
        org, group, person, shared, second = (p.pk for p in self.rules)
        self.assertEqual(
            self.change("organizations", [self.org.pk], [org, shared]), {"updated": 1}
        )
        self.assertEqual(
            self.change("groups", [self.team.pk], [group, shared]), {"updated": 1}
        )
        self.assertEqual(
            self.change("groups", [self.team.pk], [group, shared]), {"updated": 0}
        )
        self.assertEqual(
            self.change("users", [self.person.pk], [person, shared]), {"updated": 1}
        )
        self.change("groups", [self.second.pk], [second, shared])
        self.heartbeat(["ornek"])
        self.assertEqual(self.current(), [org, person, shared])
        self.team.users.add(self.person)
        self.second.users.add(self.person)
        self.assertEqual(self.current(), [org, group, second, person, shared])
        self.change("organizations", [self.other_org.pk], [person])
        rows = self.tree()
        self.assertEqual(rows["users"][0]["policies"], [person, shared])
        self.assertEqual(rows["users"][0]["effective_policies"], self.current())
        self.assertEqual(
            {r["name"]: r["user_count"] for r in rows["organizations"]},
            {"Kurum A": 1, "Kurum B": 0},
        )
        self.change("users", [self.person.pk], remove=[shared])
        self.assertEqual(self.current(), [org, group, shared, second, person])
        self.second.users.remove(self.person)
        self.assertEqual(self.current(), [org, group, shared, person])
        self.team.users.remove(self.person)
        self.assertEqual(self.current(), [org, shared, person])
        self.person.organization = self.other_org
        self.person.save(update_fields=["organization"])
        self.assertEqual(self.current(), [person])
        self.assertEqual(
            PolicyAssignment.objects.filter(
                scope="groups", target_id=self.team.pk
            ).count(),
            2,
        )
        self.heartbeat([])
        self.assertEqual(AgentTask.objects.first().payload["policies"]["user"], [])

    @patch("integration.tasks.requests.post")
    def test_committed_group_add_and_removal_dispatch_once_with_normal_gateway_protocol(
        self, send
    ):
        rule = self.rules[0]
        self.team.users.add(self.person)
        self.heartbeat(["ornek"])
        send.side_effect = [
            Mock(json=Mock(return_value={"id": "first"})),
            Mock(json=Mock(return_value={"id": "second"})),
        ]
        with self.captureOnCommitCallbacks(execute=True):
            self.change("groups", [self.team.pk], [rule.pk])
            self.change("organizations", [self.org.pk], [rule.pk])
        first = send.call_args.kwargs["json"]
        self.assertEqual(send.call_count, 1)
        self.assertEqual(
            (first["device_id"], first["action"]), ("merkez", "apply_policies")
        )
        self.assertEqual(
            first["payload"]["policies"]["user"],
            [
                {
                    "id": rule.pk,
                    "parameters": rule.parameters,
                    "username": "ornek",
                    "source": "user",
                    "policy_type__name": "apply_screensaver_timeout",
                }
            ],
        )
        with self.captureOnCommitCallbacks(execute=True):
            self.change("groups", [self.team.pk], remove=[rule.pk])
        self.assertEqual(send.call_count, 1)
        with self.captureOnCommitCallbacks(execute=True):
            self.change("organizations", [self.org.pk], remove=[rule.pk])
        self.assertEqual(send.call_count, 2)
        self.assertEqual(
            send.call_args.kwargs["json"]["payload"]["policies"],
            {"user": [], "client": []},
        )
        self.assertEqual(AgentTask.objects.filter(status="queued").count(), 2)

    def test_empty_targets_and_legacy_membership(self):
        old = User.objects.create(username="eski")
        rule = self.rules[0]
        self.change("organizations", [self.org.pk], [rule.pk])
        self.change("groups", [self.second.pk], [rule.pk])
        rows = self.tree()
        self.assertEqual(len(rows["groups"]), 2)
        self.assertTrue(all(g["user_count"] == 0 for g in rows["groups"]))
        self.heartbeat(["eski"])
        self.assertEqual(self.current(), [])
        self.team.users.add(old)
        self.assertEqual(self.current(), [rule.pk])
        self.team.users.remove(old)
        self.assertEqual(self.current(), [])

    def test_mixed_request_is_atomic_and_validates_unknown_ids(self):
        pk = self.rules[0].pk
        self.change("users", [self.person.pk], [pk], [pk], status=400)
        self.change("organizations", [99999], [pk], status=400)
        self.change("groups", [], [pk], status=400)
        self.change("users", [self.person.pk], [99999], status=400)
        r = self.client.patch(
            "/policy/targets/",
            {"targets": {"users": [self.person.pk], "groups": [99999]}, "add": [pk]},
            content_type="application/json",
            **self.headers,
        )
        self.assertEqual(r.status_code, 400)
        self.assertFalse(self.person.policies.exists())
        self.assertFalse(PolicyAssignment.objects.exists())

    @patch("integration.tasks.requests.post")
    def test_pending_assignment_never_reintroduces_a_withdrawn_policy(self, send):
        rule = self.rules[0]
        self.change("organizations", [self.org.pk], [rule.pk])
        self.heartbeat(["ornek"])
        pending = AgentTask.objects.first()
        self.change("organizations", [self.org.pk], remove=[rule.pk])
        self.heartbeat(["ornek"])
        newest = AgentTask.objects.first()
        self.assertNotEqual(newest.pk, pending.pk)
        send.return_value = Mock(json=Mock(return_value={"id": "current"}))
        dispatch(newest.pk)
        dispatch(pending.pk)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(
            send.call_args.kwargs["json"]["payload"]["policies"]["user"], []
        )
        pending.refresh_from_db()
        self.assertEqual(pending.status, "superseded")
