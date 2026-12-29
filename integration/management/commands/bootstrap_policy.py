from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import transaction

from integration.models import SeedRun
from policy.models import Policy, PolicyType


class Command(BaseCommand):
    def handle(self, *args, **options):
        with transaction.atomic():
            user, _ = (
                get_user_model().objects.select_for_update().get_or_create(username="pmys-gateway")
            )
            usable_password = user.has_usable_password()
            if not user.is_staff or not user.is_superuser or usable_password:
                user.is_staff = True
                user.is_superuser = True
                if usable_password:
                    user.set_unusable_password()
                user.save(update_fields=["is_staff", "is_superuser", "password"])
            seed, created = SeedRun.objects.get_or_create(name="policy-v1")
            if created and not PolicyType.objects.exists() and not Policy.objects.exists():
                call_command("loaddata", "policy_seed", verbosity=0)
