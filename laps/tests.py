from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIRequestFactory, force_authenticate

from client.models import Client
from .models import LapsAccessGrant
from .views import ClientSecretByKeyView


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
