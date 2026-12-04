from django.db.models import Q
from rest_framework import serializers
from .capabilities import SUPPORTED, ensure_new_assignments
from .models import PolicyType, Policy, PolicyAssignment, PolicyLog
from user.models import User


def has_assignments(queryset):
    return queryset.filter(
        Q(clients__isnull=False) | Q(users__isnull=False) | Q(assignments__isnull=False) | Q(ldapusers__isnull=False)
        | Q(target_groups__isnull=False) | Q(target_organizations__isnull=False)
    ).exists()


class PolicyTypeSerializer(serializers.ModelSerializer):
    agent_supported = serializers.SerializerMethodField()

    def get_agent_supported(self, obj):
        return obj.name in SUPPORTED

    def validate_name(self, value):
        if self.instance and value != self.instance.name and value not in SUPPORTED:
            if has_assignments(Policy.objects.filter(policy_type=self.instance)):
                raise serializers.ValidationError("Atanmış politikalarda desteklenmeyen bir ajan türüne geçilemez.")
        return value

    class Meta:
        model = PolicyType
        fields = "__all__"
        read_only_fields = ["id", "created_at"]


class PolicySerializer(serializers.ModelSerializer):
    agent_supported = serializers.SerializerMethodField()

    def get_agent_supported(self, obj):
        return obj.policy_type.name in SUPPORTED

    def validate_policy_type(self, value):
        if self.instance and value.pk != self.instance.policy_type_id and value.name not in SUPPORTED:
            if has_assignments(Policy.objects.filter(pk=self.instance.pk)):
                raise serializers.ValidationError("Atanmış politikada desteklenmeyen bir ajan türüne geçilemez.")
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
        attrs = super().validate(attrs)
        policy = attrs.get("policy") or getattr(self.instance, "policy", None)
        recipient = attrs.get("assigned_to") or getattr(self.instance, "assigned_to", None)
        unchanged = self.instance and self.instance.policy_id == policy.pk and self.instance.assigned_to_id == getattr(recipient, "pk", None)
        if policy and not unchanged:
            ensure_new_assignments([policy])
        return attrs

    policy = PolicySerializer(read_only=True)
    assigned_to_username = serializers.CharField(source="assigned_to.username", read_only=True)

    class Meta:
        model = PolicyAssignment
        fields = [
            "id",
            "policy_id",
            "assigned_to_id",
            "scope",
            "target_id",
            "target_name",
            "action",
            "policy",
            "assigned_to_username",
            "created_at",
        ]
        read_only_fields = ["id", "created_at", "scope", "target_id", "target_name", "action"]


class PolicyLogSerializer(serializers.ModelSerializer):
    policy_name = serializers.CharField(source="policy.name", read_only=True)
    assigned_to_username = serializers.CharField(source="assigned_to.username", read_only=True)

    class Meta:
        model = PolicyLog
        fields = "__all__"
        read_only_fields = ["id", "timestamp"]
