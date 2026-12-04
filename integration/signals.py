from django.db import transaction
from django.db.models import Q
from django.db.models.signals import m2m_changed, post_save, pre_delete
from django.dispatch import receiver

from client.models import Client, ClientLog
from policy.models import Policy
from user.models import Group, Organization, User

from .tasks import sync_policies


def refresh_clients(query):
    ids = list(query.values_list("pk", flat=True).distinct().order_by("pk"))
    if ids:

        def refresh():
            for client in Client.objects.filter(pk__in=ids).order_by("pk"):
                sync_policies(client)

        transaction.on_commit(refresh)


def organization_clients(ids):
    return Client.objects.filter(
        Q(users_logged_in__organization_id__in=ids)
        | Q(
            users_logged_in__organization__isnull=True,
            users_logged_in__groups__organization_id__in=ids,
        )
    )


@receiver(m2m_changed, sender=Client.policies.through)
def client_policies_changed(sender, instance, action, reverse, pk_set, **kwargs):
    if reverse or action not in {"post_add", "post_remove", "post_clear"}:
        return
    event = "policy_assigned" if action == "post_add" else "policy_removed"
    if pk_set:
        for policy in Policy.objects.filter(pk__in=pk_set):
            message = (
                f"{policy.name} atandı."
                if action == "post_add"
                else f"{policy.name} kaldırıldı."
            )
            ClientLog.objects.create(
                client=instance,
                action=event,
                details={"policy_name": policy.name, "message": message},
            )
    elif action == "post_clear":
        ClientLog.objects.create(
            client=instance,
            action=event,
            details={"message": "Tüm istemci politikaları kaldırıldı."},
        )
    refresh_clients(Client.objects.filter(pk=instance.pk))


@receiver(m2m_changed, sender=User.policies.through)
def user_policies_changed(sender, instance, action, reverse, pk_set, **kwargs):
    if action.startswith("pre_"):
        ids = (
            (instance.users.values_list("pk", flat=True) if pk_set is None else pk_set)
            if reverse
            else [instance.pk]
        )
        refresh_clients(Client.objects.filter(users_logged_in__in=ids))


@receiver(m2m_changed, sender=Group.users.through)
def members_changed(sender, instance, action, reverse, pk_set, **kwargs):
    if action.startswith("pre_"):
        if reverse:
            ids = [instance.pk]
        else:
            ids = (
                instance.users.values_list("pk", flat=True)
                if pk_set is None
                else pk_set
            )
        refresh_clients(Client.objects.filter(users_logged_in__in=ids))


@receiver(m2m_changed, sender=Policy.target_groups.through)
@receiver(m2m_changed, sender=Policy.target_organizations.through)
def inherited_assignment_changed(sender, instance, action, reverse, pk_set, **kwargs):
    if not action.startswith("pre_"):
        return
    is_group = sender is Policy.target_groups.through
    if reverse:
        ids = [instance.pk]
    elif pk_set is not None:
        ids = pk_set
    else:
        targets = instance.target_groups if is_group else instance.target_organizations
        ids = targets.values_list("pk", flat=True)
    refresh_clients(
        Client.objects.filter(users_logged_in__groups__in=ids)
        if is_group
        else organization_clients(ids)
    )


@receiver(post_save, sender=User)
@receiver(post_save, sender=Group)
def target_changed(sender, instance, created, update_fields, **kwargs):
    if created:
        return
    watched = {"organization", "organization_id", "is_active", "username"}
    if update_fields is None or watched.intersection(update_fields):
        if sender is User:
            refresh_clients(instance.clients.all())
        else:
            refresh_clients(Client.objects.filter(users_logged_in__groups=instance))


@receiver(post_save, sender=Policy)
def policy_changed(sender, instance, created, **kwargs):
    if not created:
        refresh_clients(clients_using_policy(instance))


def clients_using_policy(policy):
    scope = (
        Q(policies=policy)
        | Q(users_logged_in__policies=policy)
        | Q(users_logged_in__groups__policies=policy)
    )
    return Client.objects.filter(scope) | organization_clients(
        policy.target_organizations.all()
    )


@receiver(pre_delete, sender=Policy)
@receiver(pre_delete, sender=Group)
@receiver(pre_delete, sender=Organization)
@receiver(pre_delete, sender=User)
def target_deleted(sender, instance, **kwargs):
    if sender is Policy:
        clients = clients_using_policy(instance)
    elif sender is Group:
        clients = Client.objects.filter(users_logged_in__groups=instance)
    elif sender is Organization:
        clients = organization_clients([instance.pk])
    else:
        clients = instance.clients.all()
    refresh_clients(clients)
