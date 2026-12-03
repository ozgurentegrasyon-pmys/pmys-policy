import logging
import time
from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import close_old_connections
from django.utils import timezone

from client.models import Client
from integration.models import AgentTask
from integration.tasks import dispatch


class Command(BaseCommand):
    def handle(self, *args, **options):
        last_ldap = 0
        logger = logging.getLogger(__name__)
        while True:
            close_old_connections()
            for task_id in AgentTask.objects.filter(status="pending").values_list("pk", flat=True)[
                :100
            ]:
                try:
                    dispatch(task_id)
                except Exception:
                    logger.exception("Policy task dispatch failed")
            Client.objects.filter(
                last_seen__lt=timezone.now() - timedelta(minutes=3), is_active=True
            ).update(is_active=False)
            if (
                settings.AUTH_LDAP_BIND_DN
                and time.monotonic() - last_ldap >= settings.LDAP_SYNC_INTERVAL
            ):
                try:
                    from directory.sync import full_sync

                    full_sync()
                except Exception:
                    logger.exception("LDAP synchronization failed")
                last_ldap = time.monotonic()
            time.sleep(5)
