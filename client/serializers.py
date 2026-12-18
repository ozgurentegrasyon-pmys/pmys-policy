from utils.logs import without_secrets
from django.db import transaction
from rest_framework import serializers
from policy.capabilities import PolicySelectionMixin
from policy.models import Policy
from policy.parameters import AssignmentConflict
from policy.serializers import PolicySerializer
from .models import Client, ClientLog


class ClientSerializer(PolicySelectionMixin, serializers.ModelSerializer):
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
            "description",
            "last_seen",
            "created_at",
            "is_active",
            "policies",
            "policy_ids",
            "expected_policy_ids",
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
        ]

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
        if expected is not None and set(client.policies.values_list("pk", flat=True)) != set(expected):
            raise AssignmentConflict()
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
