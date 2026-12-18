from django.db import transaction
from django.db.models import Q
from django.db.models.signals import m2m_changed, post_save, pre_delete
from django.dispatch import receiver
from rest_framework.exceptions import ValidationError

from client.models import Client, ClientLog
from policy.models import Policy, PolicyAssignment
from policy.parameters import assignment_warning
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
@receiver(m2m_changed, sender=User.policies.through)
@receiver(m2m_changed, sender=Policy.target_groups.through)
@receiver(m2m_changed, sender=Policy.target_organizations.through)
def check_assignment(sender, instance, action, pk_set, **kwargs):
    if action != "pre_add" or not pk_set:
        return
    ids = [instance.pk] if isinstance(instance, Policy) else pk_set
    for policy in Policy.objects.filter(pk__in=ids).only("name", "parameters"):
        warning = assignment_warning(policy.parameters)
        if warning:
            raise ValidationError({"detail": f"{policy.name} · {warning}"})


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
@receiver(m2m_changed, sender=Policy.target_groups.through)
@receiver(m2m_changed, sender=Policy.target_organizations.through)
def record_assignment(sender, instance, action, reverse, pk_set, **kwargs):
    if action not in {"post_add", "pre_remove", "pre_clear"}:
        return
    scope, target_model, relation = {
        User.policies.through: ("users", User, "users"),
        Policy.target_groups.through: ("groups", Group, "target_groups"),
        Policy.target_organizations.through: ("organizations", Organization, "target_organizations"),
    }[sender]
    by_policy = isinstance(instance, Policy)
    related = getattr(instance, relation) if by_policy else instance.policies
    rows = related.all()
    if pk_set is not None:
        rows = rows.filter(pk__in=pk_set)
    if not by_policy:
        rows = rows.select_related("policy_type")
    changes = []
    for record in rows.order_by("pk"):
        policy, target = (instance, record) if by_policy else (record, instance)
        changes.append(PolicyAssignment(
            policy=policy, policy_name=policy.name, policy_type_name=policy.policy_type.name,
            assigned_to=target if target_model is User else None,
            scope=scope, target_id=target.pk, target_name=str(target),
            action="policy_assigned" if action == "post_add" else "policy_removed",
        ))
    PolicyAssignment.objects.bulk_create(changes)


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
