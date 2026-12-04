from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIRequestFactory, force_authenticate

from client.models import Client
from integration.models import AgentTask
from .models import LapsAccessGrant, LapsAssignment, LapsPolicy, LapsSecret
from .views import ClientSecretByKeyView, ClientRotateByKeyView, ClientsListView, client_accounts


class PasswordAccessTests(TestCase):
    def setUp(self):
        self.client_record = Client.objects.create(uuid="fixture-machine")
        self.operator = get_user_model().objects.create_user(username="fixture-operator")
        self.grant = LapsAccessGrant.objects.create(
            client=self.client_record,
            actor=self.operator.username,
            reason="Test kaydı",
            expires_at=timezone.now() + timedelta(minutes=1),
        )
        self.factory = APIRequestFactory()

    def read(self, token=None):
        headers = {"HTTP_X_LAPS_GRANT": token} if token else {}
        request = self.factory.get("/", **headers)
        force_authenticate(request, user=self.operator)
        return ClientSecretByKeyView.as_view()(request, key=self.client_record.uuid)

    def test_requires_grant_and_same_requester(self):
        self.assertEqual(self.read().status_code, 403)
        self.grant.actor = "separate-operator"
        self.grant.save()
        self.assertEqual(self.read(self.grant.token).status_code, 403)

    @patch("laps.views.svc.get_secret_for_client", return_value={"account": "test"})
    def test_grant_is_consumed_only_once(self, lookup):
        self.assertEqual(self.read(self.grant.token).status_code, 200)
        self.assertEqual(self.read(self.grant.token).status_code, 403)
        lookup.assert_called_once()

    @patch("laps.views.svc.get_secret_for_client", side_effect=PermissionError("Yetki yok."))
    def test_denied_read_is_forbidden(self, lookup):
        self.assertEqual(self.read(self.grant.token).status_code, 403)


class RotationStatusTests(TestCase):
    def setUp(self):
        self.device = Client.objects.create(
            uuid="old-device", pmys_device_id="central-device", group_dn="example-group"
        )
        self.operator = get_user_model().objects.create_user(username="fixture-operator")
        self.factory = APIRequestFactory()

    def request(self, view, method="get", **kwargs):
        request = getattr(self.factory, method)("/")
        force_authenticate(request, user=self.operator)
        return view(request, **kwargs)

    def row(self):
        return self.request(ClientsListView.as_view()).data[0]

    def accounts(self):
        return self.request(client_accounts, key=self.device.uuid).data

    def rotate(self):
        return self.request(ClientRotateByKeyView.as_view(), method="post", key=self.device.uuid)

    def task(self, policy, account, status, **changes):
        payload = {
            "account": account,
            "policy_id": policy.pk if policy else None,
            "rename": {"enabled": False, "new_name": ""},
        }
        return AgentTask.objects.create(
            client=self.device,
            action="set_local_admin_password",
            payload=payload,
            status=status,
            **changes,
        )

    def test_first_rotation_uses_default_without_disclosing_unconfirmed_secret(self):
        LapsPolicy.objects.create(name="Disabled", disabled=True)
        LapsSecret.objects.create(client=self.device, account_name="empty", password_encrypted="")
        self.assertEqual(self.accounts(), [{"account_name": "Administrator"}])
        self.assertFalse(self.row()["has_secret"])
        self.assertIsNone(self.row()["rotation_status"])
        self.assertEqual(self.rotate().status_code, 202)
        task = AgentTask.objects.get()
        self.assertEqual(task.payload["account"], "Administrator")
        self.assertIsNone(task.payload["policy_id"])
        self.assertEqual(self.row()["rotation_status"], "pending")
        self.assertFalse(self.row()["has_secret"])
        task.status = "failed"
        task.error = "ValueError: Hesap yerel yönetici tarafından yetkilendirilmemiş."
        task.completed_at = timezone.now()
        task.save()
        self.assertEqual(self.row()["rotation_status"], "failed")
        self.assertIn("izin listesinde", self.row()["rotation_error"])
        self.assertFalse(self.row()["has_secret"])

    def test_unassigned_ambiguous_history_requires_an_explicit_target(self):
        for account in ["left", "right"]:
            LapsSecret.objects.create(
                client=self.device, account_name=account, password_encrypted="fixture"
            )
        self.assertEqual(self.accounts(), [])
        self.assertEqual(self.rotate().status_code, 400)
        self.assertFalse(AgentTask.objects.exists())

    def test_confirmed_legacy_account_remains_visible_and_renewable(self):
        expiry = timezone.now() + timedelta(days=2)
        LapsSecret.objects.create(
            client=self.device,
            account_name="existing-user",
            password_encrypted="fixture",
            expires_at=expiry,
        )
        original = self.task(None, "existing-user", "completed", completed_at=timezone.now())
        self.assertEqual(self.accounts(), [{"account_name": "existing-user"}])
        row = self.row()
        self.assertTrue(row["has_secret"])
        self.assertIsNotNone(row["expires_at"])
        self.assertEqual(row["rotation_status"], "completed")
        self.assertIsNone(row["rotation_error"])
        self.assertEqual(self.rotate().status_code, 202)
        task = AgentTask.objects.exclude(pk=original.pk).get()
        self.assertEqual(task.payload["account"], "existing-user")
        self.assertIsNone(task.payload["policy_id"])
        self.assertEqual(self.row()["rotation_status"], "pending")
        self.assertTrue(self.row()["has_secret"])

    def test_legacy_readers_and_policy_link_survive_rotation(self):
        from .services import accept_secret_result, get_secret_for_client
        from . import utils
        from cryptography.fernet import Fernet

        disabled = LapsPolicy.objects.create(name="Retired", disabled=True, readers=["permitted"])
        with patch.object(utils, "_F", Fernet(Fernet.generate_key())):
            LapsSecret.objects.create(
                client=self.device,
                account_name="preserved",
                policy=disabled,
                password_encrypted=utils.enc("synthetic-only"),
            )
            with self.assertRaises(PermissionError):
                get_secret_for_client(self.device.pk, {"actor": "other"})
            self.assertEqual(
                get_secret_for_client(self.device.pk, {"actor": "permitted"})["account"],
                "preserved",
            )
            self.assertEqual(self.rotate().status_code, 202)
            task = AgentTask.objects.get()
            self.assertEqual(task.payload["policy_id"], disabled.pk)
            self.assertTrue(
                accept_secret_result(
                    task, {"account": "preserved", "password": "synthetic-new"}, True
                )
            )
            with self.assertRaises(PermissionError):
                get_secret_for_client(self.device.pk, {"actor": "other"})
            self.assertEqual(LapsSecret.objects.get().policy_id, disabled.pk)

    def test_effective_target_overrides_and_filters_latest_task_and_secret(self):
        active = LapsPolicy.objects.create(name="Group", account_name="original")
        default = LapsPolicy.objects.create(name="Default", account_name="unused")
        LapsAssignment.objects.create(
            target_type="group",
            target_id="example-group",
            policy=active,
            account_name_override="real-account",
        )
        self.assertEqual(self.accounts(), [{"account_name": "real-account"}])
        LapsSecret.objects.create(
            client=self.device, account_name="unused", policy=default, password_encrypted="fixture"
        )
        wrong = LapsSecret.objects.create(
            client=self.device,
            account_name="real-account",
            policy=default,
            password_encrypted="fixture",
        )
        self.assertFalse(self.row()["has_secret"])
        self.assertIsNone(self.row()["expires_at"])
        wrong.policy = active
        wrong.save()
        self.assertTrue(self.row()["has_secret"])
        last = self.task(active, "real-account", "queued")
        self.task(active, "other", "failed", error="must stay private")
        self.task(default, "real-account", "completed")
        self.assertEqual(self.row()["rotation_status"], "pending")
        last.status, last.error = (
            "failed",
            "ValueError: Parola döndürme HTTPS bağlantısı gerektirir.",
        )
        last.save()
        self.assertIn("HTTPS", self.row()["rotation_error"])
        last.error = "private diagnostic with sensitive fields"
        last.save()
        self.assertEqual(self.row()["rotation_status"], "failed")
        self.assertNotIn("private", self.row()["rotation_error"])
        current = self.task(active, "real-account", "completed", completed_at=timezone.now())
        self.assertEqual(self.row()["rotation_status"], "completed")
        self.assertIsNone(self.row()["rotation_error"])
        self.assertNotEqual(last.pk, current.pk)

    def test_rename_status_uses_final_account(self):
        policy = LapsPolicy.objects.create(
            name="Rename", account_name="before", rename_admin=True, rename_admin_to="after"
        )
        task = self.task(policy, "before", "queued")
        task.payload["rename"] = {"enabled": True, "new_name": "after"}
        task.save()
        self.assertEqual(self.accounts(), [{"account_name": "after"}])
        self.assertEqual(self.row()["rotation_status"], "pending")
