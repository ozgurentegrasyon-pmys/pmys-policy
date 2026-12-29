from django.conf import settings
from django.db import transaction
from django.shortcuts import get_object_or_404
from rest_framework import viewsets

from directory.ldap_client import LDAPUnavailable
from directory.revision import verify_revision
from directory.sync import lock_source, source_key
from directory.write import check_container, delete_policy_record, save_policy_record
from utils.pagination import OptionalPagination
from .models import Group, Organization, User
from .serializers import GroupSerializer, OrganizationSerializer, UserSerializer


class DirectoryViewSet(viewsets.ModelViewSet):
    pagination_class = OptionalPagination

    @property
    def ldap_configured(self):
        return bool(settings.AUTH_LDAP_SERVER_URI and settings.AUTH_LDAP_BIND_DN)

    def perform_create(self, serializer):
        if self.ldap_configured:
            save_policy_record(serializer)
            return
        if serializer.validated_data.pop("userPassword", None):
            raise LDAPUnavailable("LDAP bağlantısı yapılandırılmadan parola belirlenemez.")
        serializer.save()

    def current(self, instance):
        if self.ldap_configured:
            lock_source(source_key())
        current = get_object_or_404(type(instance).objects.select_for_update(), pk=instance.pk)
        if "expected_revision" in self.request.data:
            verify_revision(self.request.data, self.get_serializer(current).data["revision"])
        return current

    @transaction.atomic
    def perform_update(self, serializer):
        serializer.instance = self.current(serializer.instance)
        self.perform_create(serializer)

    @transaction.atomic
    def perform_destroy(self, instance):
        instance = self.current(instance)
        if self.ldap_configured:
            delete_policy_record(instance)
        else:
            check_container(instance)
            instance.delete()


class UserViewSet(DirectoryViewSet):
    queryset = (
        User.objects.select_related("organization").prefetch_related("groups").order_by("username")
    )
    serializer_class = UserSerializer


class GroupViewSet(DirectoryViewSet):
    queryset = Group.objects.select_related("organization").order_by("name", "pk")
    serializer_class = GroupSerializer


class OrganizationViewSet(DirectoryViewSet):
    queryset = Organization.objects.all().order_by("name", "pk")
    serializer_class = OrganizationSerializer
