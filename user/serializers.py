from django.db import transaction
from rest_framework import serializers
from rest_framework.validators import UniqueValidator
from policy.capabilities import PolicySelectionMixin
from policy.parameters import reviewed_policies
from directory.revision import revision
from directory.serializers import DirectoryPasswordField
from .models import User, Group, Organization


class DirectorySerializer(serializers.ModelSerializer):
    def to_representation(self, instance):
        data = super().to_representation(instance)
        fields = {
            k: v
            for k, v in data.items()
            if k
            not in {
                "last_login",
                "date_joined",
                "policies",
                "groups",
                "users",
                "organization_name",
            }
        }
        if "policies" in data:
            fields["policies"] = sorted(data["policies"])
        if "groups" in data:
            fields["groups"] = sorted(group["id"] for group in data["groups"])
        if "users" in data:
            fields["users"] = sorted(data["users"])
        data["revision"] = revision(fields)
        return data


class GroupSerializer(DirectorySerializer):
    user_count = serializers.SerializerMethodField()
    organization_name = serializers.CharField(source="organization.name", read_only=True)

    class Meta:
        model = Group
        exclude = ["directory_source", "directory_key"]

    def get_user_count(self, obj):
        return obj.users.count()


class UserSerializer(PolicySelectionMixin, DirectorySerializer):
    userPassword = DirectoryPasswordField()
    organization_name = serializers.CharField(
        source="organization.name", read_only=True, default=None
    )
    groups = GroupSerializer(many=True, read_only=True)
    group_ids = serializers.PrimaryKeyRelatedField(
        many=True, queryset=Group.objects.all(), source="groups", write_only=True, required=False
    )

    class Meta:
        model = User
        fields = "__all__"
        extra_kwargs = {
            "username": {
                "validators": [
                    UniqueValidator(
                        queryset=User.objects.all(),
                        lookup="iexact",
                        message="Bu kullanıcı adı kullanılıyor.",
                    )
                ],
                "error_messages": {
                    "required": "Kullanıcı adını girin.",
                    "blank": "Kullanıcı adını girin.",
                    "max_length": "Kullanıcı adı en fazla {max_length} karakter olabilir.",
                },
            },
        }

    @transaction.atomic
    def save(self, **kwargs):
        if self.validated_data.get("policies"):
            reviewed_policies(self.validated_data["policies"])
        return super().save(**kwargs)

    def to_representation(self, instance):
        data = super().to_representation(instance)
        if getattr(self, "password_set", False):
            data["password_set"] = True
        return data


class OrganizationSerializer(DirectorySerializer):
    group_count = serializers.SerializerMethodField()

    class Meta:
        model = Organization
        exclude = ["directory_source", "directory_key"]

    def get_group_count(self, obj):
        return obj.groups.count()
