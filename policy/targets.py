import json
from collections import defaultdict

from django.db.models import Prefetch, Q
from django.utils.crypto import salted_hmac

from user.models import Group, Organization, User
from .capabilities import SUPPORTED
from .models import Policy


def with_target_policies(users):
    policies = Policy.objects.select_related("policy_type").order_by("pk")
    groups = (
        Group.objects.select_related("organization")
        .order_by("pk")
        .prefetch_related(
            Prefetch("policies", queryset=policies),
            Prefetch("organization__policies", queryset=policies),
        )
    )
    return users.select_related("organization").prefetch_related(
        Prefetch("groups", queryset=groups),
        Prefetch("policies", queryset=policies),
        Prefetch("organization__policies", queryset=policies),
    )


def inherited_targets(user):
    groups = list(user.groups.all())
    if user.organization_id:
        organizations = [user.organization]
    else:
        by_id = {
            group.organization_id: group.organization for group in groups if group.organization_id
        }
        organizations = [by_id[pk] for pk in sorted(by_id)]
    return [*organizations, *groups]


def effective_policies(user):
    ordered = {}
    for target in [*inherited_targets(user), user]:
        for policy in target.policies.all():
            ordered.pop(policy.pk, None)
            ordered[policy.pk] = policy
    return list(ordered.values())


def membership_index(users):
    groups, organizations = defaultdict(list), defaultdict(list)
    for user in users:
        member = (user.pk, user.username, user.is_active)
        associated = set()
        for group in user.groups.all():
            groups[group.pk].append(member)
            if group.organization_id:
                associated.add(group.organization_id)
        org_ids = {user.organization_id} if user.organization_id else associated
        for org_id in org_ids:
            organizations[org_id].append(member)
    return {Group: groups, Organization: organizations}


def current_members(model, ids):
    if not ids or model is User:
        return {}
    if model is Group:
        selected = Q(groups__pk__in=ids)
    else:
        selected = Q(organization_id__in=ids) | Q(
            organization__isnull=True, groups__organization_id__in=ids
        )
    users = User.objects.filter(selected).distinct().prefetch_related("groups")
    return membership_index(users)[model]


def target_revision(target, members=()):
    values = [target._meta.label, target.pk, str(target)]
    if isinstance(target, User):
        values.extend([target.first_name, target.last_name, target.is_active])
        values.append(
            sorted(
                (
                    item._meta.label,
                    item.pk,
                    getattr(item, "organization_id", None),
                    sorted(policy.pk for policy in item.policies.all()),
                )
                for item in inherited_targets(target)
            )
        )
    else:
        values.append(sorted(members))
    if isinstance(target, (User, Group)):
        values.append(target.organization_id)
    return salted_hmac("policy.target", json.dumps(values), algorithm="sha256").hexdigest()


def target_list(users):
    users = with_target_policies(users.order_by("username"))
    members = membership_index(users)
    user_rows = []
    for user in users:
        user_rows.append(
            {
                "id": user.pk,
                "revision": target_revision(user),
                "name": " ".join(filter(None, (user.first_name, user.last_name))) or user.username,
                "username": user.username,
                "policies": [p.pk for p in user.policies.all()],
                "effective_policies": [
                    p.pk for p in effective_policies(user) if p.policy_type.name in SUPPORTED
                ]
                if user.is_active
                else [],
            }
        )
    groups = (
        Group.objects.select_related("organization")
        .prefetch_related("policies")
        .order_by("name", "pk")
    )

    return {
        "users": user_rows,
        "groups": [
            {
                "id": group.pk,
                "revision": target_revision(group, members[Group][group.pk]),
                "name": group.name,
                "organization": group.organization_id,
                "organization_name": group.organization.name if group.organization_id else "",
                "user_count": len(members[Group][group.pk]),
                "policies": sorted(p.pk for p in group.policies.all()),
            }
            for group in groups
        ],
        "organizations": [
            {
                "id": org.pk,
                "revision": target_revision(org, members[Organization][org.pk]),
                "name": org.name,
                "user_count": len(members[Organization][org.pk]),
                "policies": sorted(p.pk for p in org.policies.all()),
            }
            for org in Organization.objects.prefetch_related("policies").order_by("name", "pk")
        ],
    }
