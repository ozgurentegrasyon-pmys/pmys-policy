from rest_framework import serializers

from .files import dn_parts


class DirectoryPasswordField(serializers.CharField):
    default_error_messages = {
        "max_length": "LDAP parolası en fazla {max_length} karakter olabilir.",
        "null": "Geçerli bir LDAP parolası girin.",
    }

    def __init__(self, **kwargs):
        super().__init__(
            required=False,
            allow_blank=True,
            trim_whitespace=False,
            max_length=1024,
            write_only=True,
            style={"input_type": "password"},
            **kwargs,
        )

    def to_internal_value(self, data):
        if not isinstance(data, str) or not data.strip() or "\x00" in data:
            raise serializers.ValidationError("Geçerli bir LDAP parolası girin.")
        return super().to_internal_value(data)


class ImportUserSerializer(serializers.Serializer):
    uid = serializers.CharField(max_length=150)
    dn = serializers.CharField(required=False, allow_blank=True, allow_null=True)
    targetDn = serializers.CharField(required=False, allow_blank=True, allow_null=True)
    primaryGroup = serializers.CharField(required=False, allow_blank=True)
    groupDns = serializers.ListField(child=serializers.CharField(), required=False)
    groups = serializers.ListField(child=serializers.CharField(), required=False)
    givenName = serializers.CharField(required=False, allow_blank=True, max_length=150)
    sn = serializers.CharField(required=False, allow_blank=True, max_length=150)
    mail = serializers.EmailField(required=False, allow_blank=True, max_length=254)
    phone = serializers.CharField(required=False, allow_blank=True)
    userPassword = DirectoryPasswordField(allow_null=True)
    uidNumber = serializers.IntegerField(
        required=False, min_value=1, max_value=2147483647, allow_null=True
    )
    gidNumber = serializers.IntegerField(
        required=False, min_value=1, max_value=2147483647, allow_null=True
    )
    homeDirectory = serializers.CharField(required=False, allow_blank=True)
    loginShell = serializers.CharField(required=False, allow_blank=True)
    isActive = serializers.BooleanField(required=False)


class ImportGroupSerializer(serializers.Serializer):
    cn = serializers.CharField(required=False, max_length=150)
    name = serializers.CharField(required=False, max_length=150)
    dn = serializers.CharField(required=False, allow_blank=True, allow_null=True)
    description = serializers.CharField(required=False, allow_blank=True)
    members = serializers.ListField(child=serializers.CharField(), required=False)
    memberUids = serializers.ListField(child=serializers.CharField(), required=False)

    def validate(self, data):
        if not data.get("cn"):
            dn = data.get("dn")
            if data.get("name"):
                data["cn"] = data["name"]
            elif isinstance(dn, str) and dn.lower().startswith("cn="):
                data["cn"] = dn_parts(dn)[0][1]
            else:
                raise serializers.ValidationError("cn/name/dn alanlarından en az biri gerekli")
        return data


class ImportOrganizationSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=255)
    description = serializers.CharField(required=False, allow_blank=True)
    groups = ImportGroupSerializer(many=True, required=False)
    users = ImportUserSerializer(many=True, required=False)


class ImportPayloadSerializer(serializers.Serializer):
    organizations = ImportOrganizationSerializer(many=True, allow_empty=False)


class ImportOptionsSerializer(serializers.Serializer):
    autoCreateMissingGroups = serializers.BooleanField(required=False, default=False)
    lockMethodOverride = serializers.ChoiceField(choices=["ppolicy", "shadow"], required=False)
    dryRun = serializers.BooleanField(required=False, default=True)
    preserveExistingDn = serializers.BooleanField(required=False, default=False)


class ValidateRequestSerializer(serializers.Serializer):
    payload = serializers.JSONField(required=False)
    jobId = serializers.CharField(required=False)
    options = ImportOptionsSerializer(required=False)


class ApplyRequestSerializer(serializers.Serializer):
    applyToken = serializers.CharField()
    options = serializers.DictField(required=False)
