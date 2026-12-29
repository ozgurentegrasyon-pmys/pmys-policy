from django.db import transaction
from rest_framework import serializers
from rest_framework.decorators import api_view
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from user.models import Group, Organization, User
from .capabilities import ensure_new_assignments
from .models import Policy
from .parameters import AssignmentConflict, check_revisions
from .targets import current_members, target_list, target_revision, with_target_policies


class Identifiers(serializers.ListField):
    child = serializers.IntegerField(min_value=1, max_value=2**63 - 1)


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
    expected_revisions = serializers.DictField(
        child=serializers.CharField(max_length=64), required=False
    )
    expected_targets = serializers.DictField(
        child=serializers.DictField(child=serializers.CharField(max_length=64)), required=False
    )
    expected_policies = serializers.DictField(
        child=serializers.DictField(child=Identifiers()), required=False
    )

    def validate(self, attrs):
        if not attrs["add"] and not attrs["remove"]:
            raise ValidationError("Eklenecek veya kaldırılacak bir politika seçin.")
        for field in ("expected_targets", "expected_policies"):
            if field not in attrs:
                continue
            expected = attrs[field]
            for scope, ids in attrs["targets"].items():
                if {str(pk) for pk in ids} != expected.get(scope, {}).keys():
                    raise ValidationError("Seçilen hedeflerin atama bilgileri eksik.")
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
    with transaction.atomic():
        policies = {
            p.pk: p
            for p in Policy.objects.select_for_update(of=("self",))
            .filter(pk__in=adding | removing)
            .select_related("policy_type")
            .order_by("pk")
        }
        if policies.keys() != adding | removing:
            raise ValidationError({"detail": "Seçilen politikalardan biri artık mevcut değil."})
        check_revisions(policies.values(), delta.get("expected_revisions"))
        for scope, model in (
            ("users", User),
            ("groups", Group),
            ("organizations", Organization),
        ):
            ids = set(delta["targets"].get(scope, []))
            selected = (
                model.objects.select_for_update(of=("self",)).filter(pk__in=ids).order_by("pk")
            )
            if model is User and "expected_targets" in delta:
                selected = with_target_policies(selected)
            rows = list(selected)
            if len(rows) != len(ids):
                raise ValidationError({"detail": "Seçilen hedeflerden biri artık mevcut değil."})
            members = current_members(model, ids) if "expected_targets" in delta else {}
            for row in rows:
                if "expected_targets" in delta and delta["expected_targets"][scope][
                    str(row.pk)
                ] != target_revision(row, members.get(row.pk, ())):
                    raise AssignmentConflict(
                        "Seçilen hedeflerden biri değişti. Güncel listeyi kontrol edin."
                    )
                existing = set(row.policies.values_list("pk", flat=True))
                if "expected_policies" in delta:
                    previous = set(delta["expected_policies"][scope][str(row.pk)])
                    if (previous ^ existing) & (adding | removing):
                        raise AssignmentConflict()
                added, removed = adding - existing, removing & existing
                if not added and not removed:
                    continue
                ensure_new_assignments([policies[pk] for pk in added])
                if removed:
                    row.policies.remove(*removed)
                if added:
                    row.policies.add(*added)
                updated += 1
    return Response({"updated": updated})
