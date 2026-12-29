from utils.logs import without_secrets
from django.db import transaction
from rest_framework import serializers
from policy.capabilities import PolicySelectionMixin
from policy.models import Policy
from policy.parameters import AssignmentConflict, check_revisions, reviewed_policies
from policy.serializers import PolicySerializer
from .models import Client, ClientLog


class ClientSerializer(PolicySelectionMixin, serializers.ModelSerializer):
    policy_status = serializers.CharField(read_only=True, allow_null=True)
    policy_task_id = serializers.UUIDField(read_only=True, allow_null=True)
    expected_revisions = serializers.DictField(
        child=serializers.CharField(), required=False, write_only=True
    )
    expected_policy_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1), required=False, write_only=True
    )
    policies = PolicySerializer(many=True, read_only=True)
    policy_ids = serializers.PrimaryKeyRelatedField(
        many=True, queryset=Policy.objects.all(), source="policies", write_only=True, required=False
    )

    class Meta:
        model = Client
        fields = [
            "id",
            "uuid",
            "pmys_device_id",
            "ip_address",
            "mac_address",
            "hostname",
            "organization_dn",
            "group_dn",
            "user_dn",
            "users_logged_in",
            "reported_usernames",
            "supported_policy_types",
            "excluded_policy_ids",
            "description",
            "last_seen",
            "created_at",
            "is_active",
            "policies",
            "policy_ids",
            "expected_policy_ids",
            "expected_revisions",
            "policy_status",
            "policy_task_id",
        ]
        read_only_fields = [
            "uuid",
            "pmys_device_id",
            "hostname",
            "ip_address",
            "mac_address",
            "users_logged_in",
            "created_at",
            "last_seen",
            "is_active",
            "reported_usernames",
            "supported_policy_types",
            "excluded_policy_ids",
        ]

    def to_internal_value(self, data):
        if isinstance(data, dict):
            for key in ("policy_ids", "expected_policy_ids"):
                if key not in data:
                    continue
                values = data[key]
                if not isinstance(values, list) or any(
                    type(pk) is not int or not 0 < pk < 2**63 for pk in values
                ):
                    raise serializers.ValidationError({key: "Geçerli politika numaraları girin."})
                if len(values) != len(set(values)):
                    raise serializers.ValidationError(
                        {key: "Aynı politika birden fazla seçilemez."}
                    )
        return super().to_internal_value(data)

    def validate(self, attrs):
        if set(self.initial_data).intersection(self.Meta.read_only_fields):
            raise serializers.ValidationError(
                "Cihaz kimliği, envanter ve oturum bilgileri ajan tarafından güncellenir."
            )
        return super().validate(attrs)

    @transaction.atomic
    def update(self, instance, validated_data):
        client = Client.objects.select_for_update().get(pk=instance.pk)
        expected = validated_data.pop("expected_policy_ids", None)
        revisions = validated_data.pop("expected_revisions", None)
        current = set(client.policies.values_list("pk", flat=True))
        if expected is not None and current != set(expected):
            raise AssignmentConflict()
        if "policies" in validated_data:
            selected = {rule.pk for rule in validated_data["policies"]}
            added = [rule for rule in validated_data["policies"] if rule.pk not in current]
            rules = reviewed_policies(added, current - selected)
            check_revisions(rules.values(), revisions)
        elif revisions is not None:
            raise serializers.ValidationError("Politika seçimi gerekli.")
        return super().update(client, validated_data)


class ClientLiteSerializer(serializers.ModelSerializer):
    class Meta:
        model = Client
        fields = ["id", "uuid", "pmys_device_id", "hostname", "is_active", "last_seen"]


class ClientLogSerializer(serializers.ModelSerializer):
    details = serializers.SerializerMethodField()

    def get_details(self, row):
        return without_secrets(row.details)

    client_uuid = serializers.CharField(source="client.uuid", read_only=True)
    client_hostname = serializers.CharField(source="client.hostname", read_only=True)

    class Meta:
        model = ClientLog
        fields = "__all__"
        read_only_fields = ["client_uuid", "client_hostname", "timestamp"]
