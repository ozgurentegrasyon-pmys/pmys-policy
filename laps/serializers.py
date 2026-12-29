import hashlib
import json

from django.db import transaction
from django.forms.models import model_to_dict
from rest_framework import serializers
from client.models import Client
from .compatibility import ACCOUNT, rotation_problem
from .models import LapsPolicy, LapsAssignment, LapsAccessLog


def validate_account(value):
    if not ACCOUNT.fullmatch(value):
        raise serializers.ValidationError("Geçerli bir yerel hesap adı girin.")
    return value


def policy_revision(policy):
    snapshot = json.dumps(model_to_dict(policy), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(snapshot.encode()).hexdigest()


class LapsPolicySerializer(serializers.ModelSerializer):
    revision = serializers.SerializerMethodField()
    rotation_blocker = serializers.SerializerMethodField()

    def get_rotation_blocker(self, policy):
        return rotation_problem(policy, policy.account_name)

    length = serializers.IntegerField(required=False, min_value=16, max_value=128)
    rotation_days = serializers.IntegerField(required=False, min_value=0, max_value=3650)
    view_ttl_seconds = serializers.IntegerField(required=False, min_value=1, max_value=300)
    readers = serializers.ListField(
        child=serializers.CharField(max_length=120, allow_blank=False),
        required=False,
        allow_empty=True,
    )

    def get_revision(self, policy):
        return policy_revision(policy)

    def validate(self, values):
        def option(name):
            if name in values:
                return values[name]
            if self.instance:
                return getattr(self.instance, name)
            return LapsPolicy._meta.get_field(name).get_default()

        if self.instance and set(values) <= {"disabled", "is_default"} and values.get("disabled"):
            values["is_default"] = False
            return values
        validate_account(option("account_name"))
        if not 16 <= option("length") <= 128:
            raise serializers.ValidationError(
                "Parola uzunluğunu 16 ile 128 karakter arasında belirleyin."
            )
        if not any(option("use_" + name) for name in ("upper", "lower", "digits", "symbols")):
            raise serializers.ValidationError("En az bir karakter türü seçin.")
        if option("rename_admin") or option("post_auth_action") != "none":
            raise serializers.ValidationError(
                "Bu ajan hesap adını değiştirmeyi veya ek bir işlem başlatmayı desteklemiyor."
            )
        if option("backup_directory") != "db" or option("allow_plaintext_backup"):
            raise serializers.ValidationError("Parolalar yalnızca sunucuda şifreli saklanabilir.")
        if option("rotate_on_unlock"):
            raise serializers.ValidationError(
                "Bu yenileme tetikleyicisi ajan tarafından desteklenmiyor."
            )
        if "readers" in values:
            values["readers"] = list(dict.fromkeys(values["readers"]))
        if not self.instance:
            values.setdefault("is_default", False)
        if option("is_default") and option("disabled"):
            values["is_default"] = False
        return values

    @transaction.atomic
    def save(self, **kwargs):
        if self.validated_data.get("is_default"):
            LapsPolicy.objects.filter(is_default=True).update(is_default=False)
        return super().save(**kwargs)

    class Meta:
        model = LapsPolicy
        fields = "__all__"


class LapsAssignmentSerializer(serializers.ModelSerializer):
    policy_name = serializers.CharField(source="policy.name", read_only=True)
    policy_disabled = serializers.BooleanField(source="policy.disabled", read_only=True)
    account_name_override = serializers.CharField(max_length=120, allow_blank=True, default="")

    def validate(self, values):
        if values["policy"].disabled:
            raise serializers.ValidationError("Devre dışı bir politika atanamaz.")
        policy = values["policy"]
        issue = rotation_problem(policy, values["account_name_override"] or policy.account_name)
        if issue and values.get("enabled", True):
            raise serializers.ValidationError({"detail": issue})
        if values["account_name_override"]:
            validate_account(values["account_name_override"])
        if (
            values["target_type"] == "client"
            and not Client.objects.filter(uuid=values["target_id"]).exists()
        ):
            raise serializers.ValidationError("İstemci bulunamadı.")
        return values

    class Meta:
        validators = []
        model = LapsAssignment
        fields = [
            "id",
            "policy_name",
            "policy_disabled",
            "target_type",
            "target_id",
            "policy",
            "account_name_override",
            "enabled",
            "created_at",
        ]


class ClientLiteSerializer(serializers.ModelSerializer):
    last_seen = serializers.SerializerMethodField()
    has_secret = serializers.BooleanField(read_only=True)
    expires_at = serializers.DateTimeField(read_only=True, allow_null=True)
    rotation_status = serializers.CharField(read_only=True, allow_null=True)
    rotation_error = serializers.CharField(read_only=True, allow_null=True)
    rotation_blocker = serializers.CharField(read_only=True, allow_blank=True)

    class Meta:
        model = Client
        fields = [
            "id",
            "uuid",
            "hostname",
            "ip_address",
            "mac_address",
            "is_active",
            "created_at",
            "last_seen",
            "has_secret",
            "expires_at",
            "rotation_status",
            "rotation_error",
            "rotation_blocker",
        ]

    def get_last_seen(self, obj: Client):
        return obj.last_seen or getattr(obj, "last_logged_at", None)


class LapsPolicySlimSerializer(serializers.ModelSerializer):
    class Meta:
        model = LapsPolicy
        fields = [
            "id",
            "name",
            "description",
            "account_name",
            "length",
            "use_upper",
            "use_lower",
            "use_digits",
            "use_symbols",
            "rotation_days",
            "view_ttl_seconds",
            "history_keep",
            "backup_directory",
            "post_auth_action",
            "post_auth_delay_minutes",
            "enforce_max_age",
            "rotate_on_unlock",
            "allow_plaintext_backup",
            "rename_admin",
            "rename_admin_to",
            "readers",
            "disabled",
            "created_at",
        ]


class LapsAccessLogSerializer(serializers.ModelSerializer):
    client_id = serializers.IntegerField(source="client.id", read_only=True)
    client_uuid = serializers.CharField(source="client.uuid", read_only=True)
    client_hostname = serializers.CharField(source="client.hostname", read_only=True)
    account_name = serializers.SerializerMethodField()

    class Meta:
        model = LapsAccessLog
        fields = [
            "id",
            "action",
            "requested_by",
            "result",
            "created_at",
            "client_id",
            "client_uuid",
            "client_hostname",
            "account_name",
            "secret_version",
            "reason",
            "ticket",
            "ip",
            "user_agent",
        ]

    def get_account_name(self, obj):
        return obj.account_snapshot or getattr(obj.secret, "account_name", "")
