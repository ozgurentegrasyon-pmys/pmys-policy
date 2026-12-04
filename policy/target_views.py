from django.db import transaction
from rest_framework import serializers
from rest_framework.decorators import api_view
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from user.models import Group, Organization, User
from .capabilities import ensure_new_assignments
from .models import Policy, PolicyAssignment
from .targets import target_list


class Identifiers(serializers.ListField):
    child = serializers.IntegerField(min_value=1)


class TargetsSerializer(serializers.Serializer):
    users = Identifiers(required=False)
    groups = Identifiers(required=False)
    organizations = Identifiers(required=False)

    def to_internal_value(self, data):
        attrs = super().to_internal_value(data)
        if set(data) - set(self.fields):
            raise ValidationError("Geçersiz hedef türü.")
        if not any(attrs.values()):
            raise ValidationError("Bir hedef seçin.")
        return attrs


class ChangeSerializer(serializers.Serializer):
    targets = TargetsSerializer()
    add = Identifiers(default=list)
    remove = Identifiers(default=list)

    def validate(self, attrs):
        if set(attrs["add"]) & set(attrs["remove"]):
            raise ValidationError("Aynı politika hem eklenip hem kaldırılamaz.")
        return attrs


@api_view(["GET", "PATCH"])
def targets(request):
    if request.method == "GET":
        return Response(target_list(User.objects.all()))
    form = ChangeSerializer(data=request.data)
    form.is_valid(raise_exception=True)
    delta = form.validated_data
    adding, removing = set(delta["add"]), set(delta["remove"])
    updated = 0
    history = []
    with transaction.atomic():
        policies = {
            p.pk: p
            for p in Policy.objects.filter(pk__in=adding | removing)
            .select_related("policy_type")
            .order_by("pk")
        }
        if policies.keys() != adding | removing:
            raise ValidationError(
                {"detail": "Seçilen politikalardan biri artık mevcut değil."}
            )
        for scope, model in (
            ("users", User),
            ("groups", Group),
            ("organizations", Organization),
        ):
            ids = set(delta["targets"].get(scope, []))
            rows = list(
                model.objects.select_for_update().filter(pk__in=ids).order_by("pk")
            )
            if len(rows) != len(ids):
                raise ValidationError(
                    {"detail": "Seçilen hedeflerden biri artık mevcut değil."}
                )
            for row in rows:
                existing = set(row.policies.values_list("pk", flat=True))
                added, removed = adding - existing, removing & existing
                if not added and not removed:
                    continue
                ensure_new_assignments([policies[pk] for pk in added])
                if removed:
                    row.policies.remove(*removed)
                if added:
                    row.policies.add(*added)
                for action, changed in (
                    ("policy_removed", removed),
                    ("policy_assigned", added),
                ):
                    history.extend(
                        PolicyAssignment(
                            policy=policies[pk],
                            assigned_to=row if scope == "users" else None,
                            scope=scope,
                            target_id=row.pk,
                            target_name=str(row),
                            action=action,
                        )
                        for pk in sorted(changed)
                    )
                updated += 1
        PolicyAssignment.objects.bulk_create(history)
    return Response({"updated": updated})
