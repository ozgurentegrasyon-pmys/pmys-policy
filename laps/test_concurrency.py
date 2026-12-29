from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest import skipUnless

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import connection, connections
from django.db.models.signals import post_save
from django.test import Client, TransactionTestCase

from laps.models import LapsAssignment, LapsPolicy


@skipUnless(connection.vendor == "postgresql", "PostgreSQL")
class ConcurrentPolicyTests(TransactionTestCase):
    def setUp(self):
        get_user_model().objects.create_user("pmys-gateway")

    def submit(self, path, body):
        try:
            return (
                Client()
                .post(
                    "/laps/api/" + path,
                    body,
                    content_type="application/json",
                    HTTP_X_PMYS_INTERNAL=settings.PMYS_INTERNAL_TOKEN,
                    HTTP_X_PMYS_USER="operator",
                )
                .status_code
            )
        finally:
            connections.close_all()

    def overlapping_posts(self, model, path, first, second):
        inserted, release = Event(), Event()

        def pause_first(sender, **kwargs):
            if not inserted.is_set():
                inserted.set()
                release.wait(5)

        post_save.connect(pause_first, sender=model)
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                previous = pool.submit(self.submit, path, first)
                self.assertTrue(inserted.wait(5))
                latest = pool.submit(self.submit, path, second)
                latest.add_done_callback(lambda future: release.set())
                release.wait(1)
                release.set()
                self.assertEqual(previous.result(), 201)
                self.assertEqual(latest.result(), 201)
        finally:
            post_save.disconnect(pause_first, sender=model)

    def test_only_one_active_assignment_for_the_same_group(self):
        first, second = (
            LapsPolicy.objects.create(name=name, is_default=False) for name in ("A", "B")
        )
        target = {"target_type": "group", "target_id": "cn=Grup"}
        self.overlapping_posts(
            LapsAssignment,
            "assignments/",
            {**target, "policy": first.pk},
            {**target, "policy": second.pk},
        )
        self.assertEqual(
            list(LapsAssignment.objects.filter(enabled=True).values_list("policy_id", flat=True)),
            [second.pk],
        )

    def test_only_one_default_after_concurrent_creation(self):
        self.overlapping_posts(
            LapsPolicy,
            "policies/",
            {"name": "A", "is_default": True},
            {"name": "B", "is_default": True},
        )
        self.assertEqual(
            list(LapsPolicy.objects.filter(is_default=True).values_list("name", flat=True)), ["B"]
        )
