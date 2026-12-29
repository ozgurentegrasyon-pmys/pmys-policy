from user.models import User
from utils.logs import without_secrets
from django.db.models import Q
from django.db import transaction
from rest_framework import serializers
from .parameters import (
    AssignmentConflict,
    SECRET_FIELDS,
    assignment_warning,
    public_parameters,
    reviewed_policies,
    revision,
    validate_parameters,
)
from .capabilities import SUPPORTED, ensure_new_assignments
from .models import PolicyType, Policy, PolicyAssignment, PolicyLog


def has_assignments(queryset):
    return queryset.filter(
        Q(clients__isnull=False)
        | Q(users__isnull=False)
        | Q(ldapusers__isnull=False)
        | Q(target_groups__isnull=False)
        | Q(target_organizations__isnull=False)
    ).exists()


class PolicyTypeSerializer(serializers.ModelSerializer):
    def to_representation(self, instance):
        result = super().to_representation(instance)
        result["parameters"] = public_parameters(instance.parameters)
        return result

    agent_supported = serializers.SerializerMethodField()

    def get_agent_supported(self, obj):
        return obj.name in SUPPORTED

    def validate_name(self, value):
        if self.instance and value != self.instance.name and value not in SUPPORTED:
            if has_assignments(Policy.objects.filter(policy_type=self.instance)):
                raise serializers.ValidationError(
                    "Atanmış politikalarda desteklenmeyen bir ajan türüne geçilemez."
                )
        return value

    @transaction.atomic
    def update(self, instance, validated_data):
        current = PolicyType.objects.select_for_update().filter(pk=instance.pk).first()
        if not current or current.name != instance.name:
            raise AssignmentConflict("Politika türü değişti. Kataloğu yenileyin.")
        name = validated_data.get("name", current.name)
        if name != current.name and name not in SUPPORTED:
            rules = Policy.objects.filter(policy_type=current).select_for_update().order_by("pk")
            list(rules.values_list("pk", flat=True))
            self.validate_name(name)
        return super().update(current, validated_data)

    class Meta:
        model = PolicyType
        fields = "__all__"
        read_only_fields = ["id", "created_at"]


class PolicySerializer(serializers.ModelSerializer):
    expected_revision = serializers.CharField(required=False, write_only=True, max_length=64)

    def to_representation(self, instance):
        result = super().to_representation(instance)
        result["revision"] = revision(instance)
        result["assignment_warning"] = assignment_warning(
            instance.parameters, instance.policy_type.name
        )
        result["parameters"] = public_parameters(instance.parameters)
        result["policy_type_parameters"] = public_parameters(instance.policy_type.parameters)
        result["configured_parameters"] = sorted(
            key for key in SECRET_FIELDS if (instance.parameters or {}).get(key)
        )
        return result

    def validate(self, attrs):
        attrs = super().validate(attrs)
        if not self.instance:
            attrs.pop("expected_revision", None)
            attrs["parameters"] = validate_parameters(
                attrs["policy_type"].name, attrs.get("parameters", {}), {}
            )
        return attrs

    @transaction.atomic
    def update(self, instance, validated_data):
        current = Policy.objects.select_for_update().filter(pk=instance.pk).first()
        if current is None:
            raise AssignmentConflict("Bu politika artık mevcut değil. Kataloğu yenileyin.")
        expected = validated_data.pop("expected_revision", None)
        if expected is not None and revision(current) != expected:
            raise AssignmentConflict("Bu politika değişti. Güncel kaydı açıp yeniden deneyin.")
        kind = validated_data.get("policy_type", current.policy_type)
        if kind.pk != current.policy_type_id and kind.name not in SUPPORTED:
            if has_assignments(Policy.objects.filter(pk=current.pk)):
                raise AssignmentConflict(
                    "Atama değişti. Ajanın desteklediği bir politika türü seçin."
                )
        if "parameters" in validated_data or kind.pk != current.policy_type_id:
            previous = current.parameters if kind.pk == current.policy_type_id else {}
            validated_data["parameters"] = validate_parameters(
                kind.name, validated_data.get("parameters", {}), previous or {}
            )
        return super().update(current, validated_data)

    agent_supported = serializers.SerializerMethodField()

    def get_agent_supported(self, obj):
        return obj.policy_type.name in SUPPORTED

    def validate_policy_type(self, value):
        if (
            self.instance
            and value.pk != self.instance.policy_type_id
            and value.name not in SUPPORTED
        ):
            if has_assignments(Policy.objects.filter(pk=self.instance.pk)):
                raise serializers.ValidationError(
                    "Atanmış politikada desteklenmeyen bir ajan türüne geçilemez."
                )
        return value

    policy_type_name = serializers.CharField(source="policy_type.name", read_only=True)
    policy_type_parameters = serializers.JSONField(source="policy_type.parameters", read_only=True)
    is_cis = serializers.BooleanField(source="policy_type.is_cis", read_only=True)

    class Meta:
        model = Policy
        fields = [
            "id",
            "name",
            "description",
            "parameters",
            "created_at",
            "policy_type",
            "policy_type_name",
            "policy_type_parameters",
            "expected_revision",
            "is_cis",
            "agent_supported",
        ]
        read_only_fields = ["id", "created_at"]


class PolicyAssignmentSerializer(serializers.ModelSerializer):
    policy_id = serializers.PrimaryKeyRelatedField(
        source="policy", queryset=Policy.objects.all(), write_only=True
    )
    assigned_to_id = serializers.PrimaryKeyRelatedField(
        source="assigned_to", queryset=User.objects.all(), write_only=True
    )

    def validate(self, attrs):
        policy = attrs.get("policy")
        recipient = attrs.get("assigned_to", getattr(self.instance, "assigned_to", None))
        if policy and (
            not self.instance
            or self.instance.policy_id != policy.pk
            or self.instance.assigned_to_id != getattr(recipient, "pk", None)
        ):
            ensure_new_assignments([policy])
        return attrs

    @transaction.atomic
    def create(self, validated_data):
        selected = validated_data["policy"]
        rule = reviewed_policies([selected])[selected.pk]
        person = (
            User.objects.select_for_update().filter(pk=validated_data["assigned_to"].pk).first()
        )
        if not person:
            raise serializers.ValidationError("Kullanıcı veya politika artık mevcut değil.")
        if person.policies.filter(pk=rule.pk).exists():
            raise serializers.ValidationError("Bu politika kullanıcıya zaten atanmış.")
        person.policies.add(rule)
        return PolicyAssignment.objects.filter(
            policy=rule, assigned_to=person, action="policy_assigned"
        ).latest("pk")

    assigned_to_username = serializers.CharField(source="assigned_to.username", read_only=True)
    policy = serializers.SerializerMethodField()

    def get_policy(self, row):
        return {
            "id": row.policy_id,
            "name": row.policy_name or getattr(row.policy, "name", ""),
            "policy_type_name": row.policy_type_name
            or (row.policy.policy_type.name if row.policy else ""),
        }

    class Meta:
        model = PolicyAssignment
        read_only_fields = [
            "scope",
            "target_id",
            "target_name",
            "action",
            "policy_name",
            "policy_type_name",
        ]
        fields = [
            "policy_id",
            "assigned_to_id",
            "id",
            "scope",
            "target_id",
            "target_name",
            "action",
            "policy",
            "policy_name",
            "policy_type_name",
            "assigned_to_username",
            "created_at",
        ]


class PolicyLogSerializer(serializers.ModelSerializer):
    details = serializers.SerializerMethodField()

    def get_details(self, row):
        return without_secrets(row.details)

    class Meta:
        model = PolicyLog
        fields = "__all__"
