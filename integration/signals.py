from django.db.models.signals import m2m_changed, post_save
from django.dispatch import receiver

from client.models import Client, ClientLog
from policy.models import Policy
from user.models import User

from .tasks import sync_policies


@receiver(m2m_changed, sender=Client.policies.through)
def client_policies_changed(sender, instance, action, reverse, pk_set, **kwargs):
    if reverse or action not in {"post_add", "post_remove", "post_clear"}:
        return
    event = "policy_assigned" if action == "post_add" else "policy_removed"
    if pk_set:
        for policy in Policy.objects.filter(pk__in=pk_set):
            message = (
                f"{policy.name} atandı." if action == "post_add" else f"{policy.name} kaldırıldı."
            )
            ClientLog.objects.create(
                client=instance,
                action=event,
                details={"policy_name": policy.name, "message": message},
            )
    else:
        ClientLog.objects.create(
            client=instance,
            action=event,
            details={"message": "Tüm istemci politikaları kaldırıldı."},
        )
    sync_policies(instance)


@receiver(m2m_changed, sender=User.policies.through)
def user_policies_changed(sender, instance, action, reverse, **kwargs):
    if not reverse and action in {"post_add", "post_remove", "post_clear"}:
        for client in instance.clients.all():
            sync_policies(client)


@receiver(post_save, sender=Policy)
def policy_changed(sender, instance, created, **kwargs):
    if not created:
        clients = Client.objects.filter(policies=instance) | Client.objects.filter(
            users_logged_in__policies=instance
        )
        for client in clients.distinct():
            sync_policies(client)
