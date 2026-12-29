from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from client.models import Client, ClientLog


class LapsClientActivityTests(TestCase):
    def setUp(self):
        get_user_model().objects.create_user("pmys-gateway")
        self.client.defaults["HTTP_X_PMYS_INTERNAL"] = settings.PMYS_INTERNAL_TOKEN
        self.device = Client.objects.create(uuid="masa", is_active=False)

    def last_seen(self):
        response = self.client.get("/laps/api/clients/")
        self.assertEqual(response.status_code, 200)
        return response.json()[0]["last_seen"]

    def test_assignment_is_not_evidence_of_agent_connectivity(self):
        ClientLog.objects.create(client=self.device, action="policy_assigned")
        self.assertIsNone(self.last_seen())

    def test_legacy_connection_precedes_a_later_administrator_action(self):
        connected = ClientLog.objects.create(client=self.device, action="connected")
        ClientLog.objects.create(client=self.device, action="policy_removed")
        self.assertEqual(parse_datetime(self.last_seen()), connected.timestamp)

    def test_agent_heartbeat_remains_authoritative(self):
        self.device.last_seen = timezone.now()
        self.device.save()
        ClientLog.objects.create(client=self.device, action="login")
        self.assertEqual(parse_datetime(self.last_seen()), self.device.last_seen)
