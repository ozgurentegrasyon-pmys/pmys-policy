from django.conf import settings
from rest_framework import viewsets

from directory.write import delete_policy_record, save_policy_record
from utils.pagination import OptionalPagination
from .models import Group, Organization, User
from .serializers import GroupSerializer, OrganizationSerializer, UserSerializer


class DirectoryViewSet(viewsets.ModelViewSet):
    pagination_class = OptionalPagination

    def perform_create(self, serializer):
        if settings.AUTH_LDAP_SERVER_URI and settings.AUTH_LDAP_BIND_DN:
            save_policy_record(serializer)
        else:
            serializer.save()

    def perform_update(self, serializer):
        self.perform_create(serializer)

    def perform_destroy(self, instance):
        if settings.AUTH_LDAP_SERVER_URI and settings.AUTH_LDAP_BIND_DN:
            delete_policy_record(instance)
        else:
            instance.delete()


class UserViewSet(DirectoryViewSet):
    queryset = User.objects.select_related("organization").prefetch_related("groups").order_by("username")
    serializer_class = UserSerializer


class GroupViewSet(DirectoryViewSet):
    queryset = Group.objects.select_related("organization").order_by("name", "pk")
    serializer_class = GroupSerializer


class OrganizationViewSet(DirectoryViewSet):
    queryset = Organization.objects.all().order_by("name", "pk")
    serializer_class = OrganizationSerializer
