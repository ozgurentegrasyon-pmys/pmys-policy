from django.db.models import Count, Prefetch

from user.models import Group, Organization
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


def effective_policies(user):
    groups = list(user.groups.all())
    if user.organization_id:
        organizations = [user.organization]
    else:
        by_id = {
            group.organization_id: group.organization
            for group in groups
            if group.organization_id
        }
        organizations = [by_id[pk] for pk in sorted(by_id)]
    ordered = {}
    for target in [*organizations, *groups, user]:
        for policy in target.policies.all():
            ordered.pop(policy.pk, None)
            ordered[policy.pk] = policy
    return list(ordered.values())


def target_list(users):
    members = {}
    user_rows = []
    for user in with_target_policies(users.order_by("username")):
        org_ids = (
            {user.organization_id}
            if user.organization_id
            else {
                group.organization_id
                for group in user.groups.all()
                if group.organization_id
            }
        )
        for org_id in org_ids:
            members[org_id] = members.get(org_id, 0) + 1
        user_rows.append(
            {
                "id": user.pk,
                "name": " ".join(filter(None, (user.first_name, user.last_name)))
                or user.username,
                "username": user.username,
                "policies": [p.pk for p in user.policies.all()],
                "effective_policies": [p.pk for p in effective_policies(user) if p.policy_type.name in SUPPORTED]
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
                "name": group.name,
                "organization": group.organization_id,
                "organization_name": group.organization.name
                if group.organization_id
                else "",
                "user_count": group.member_count,
                "policies": sorted(p.pk for p in group.policies.all()),
            }
            for group in groups.annotate(member_count=Count("users"))
        ],
        "organizations": [
            {
                "id": org.pk,
                "name": org.name,
                "user_count": members.get(org.pk, 0),
                "policies": sorted(p.pk for p in org.policies.all()),
            }
            for org in Organization.objects.prefetch_related("policies").order_by(
                "name", "pk"
            )
        ],
    }
