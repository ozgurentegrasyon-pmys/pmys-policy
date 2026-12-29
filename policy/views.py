from django.db import transaction
from rest_framework import viewsets
from rest_framework.exceptions import ValidationError

from utils.logs import HistoryMixin, result_source
from utils.pagination import OptionalPagination

from .models import PolicyType, Policy, PolicyAssignment, PolicyLog
from .parameters import AssignmentConflict, revision
from .serializers import (
    PolicyTypeSerializer,
    PolicySerializer,
    PolicyAssignmentSerializer,
    PolicyLogSerializer,
)


class PolicyTypeViewSet(viewsets.ModelViewSet):
    queryset = PolicyType.objects.all().order_by("name")
    serializer_class = PolicyTypeSerializer
    pagination_class = OptionalPagination


class PolicyViewSet(viewsets.ModelViewSet):
    queryset = Policy.objects.select_related("policy_type").order_by("name")
    serializer_class = PolicySerializer
    pagination_class = OptionalPagination

    @transaction.atomic
    def perform_destroy(self, instance):
        data = self.request.data
        if not isinstance(data, dict):
            raise ValidationError({"detail": "Silme isteği geçersiz."})
        current = Policy.objects.select_for_update().filter(pk=instance.pk).first()
        if current is None:
            raise AssignmentConflict("Bu politika zaten kaldırıldı. Kataloğu yenileyin.")
        if "expected_revision" in data and data["expected_revision"] != revision(current):
            raise AssignmentConflict("Politika değişti. Silmeden önce güncel kaydı inceleyin.")
        current.delete()


class PolicyAssignmentViewSet(HistoryMixin, viewsets.ModelViewSet):
    http_method_names = ["get", "head", "options", "post"]
    queryset = PolicyAssignment.objects.select_related(
        "policy__policy_type", "assigned_to"
    ).order_by("-created_at", "-pk")
    serializer_class = PolicyAssignmentSerializer
    search_fields = (
        "target_name",
        "assigned_to__username",
        "policy_name",
        "policy_type_name",
        "created_at",
    )
    search_scope = True


class PolicyLogViewSet(HistoryMixin, viewsets.ReadOnlyModelViewSet):
    queryset = (
        PolicyLog.objects.alias(origin=result_source())
        .filter(origin="user")
        .order_by("-timestamp", "-pk")
    )
    serializer_class = PolicyLogSerializer
    search_fields = (
        "details__username",
        "details__client_uuid",
        "details__hostname",
        "details__client_hostname",
        "details__policy_name",
        "details__policy_type",
        "details__message",
        "details__task_id",
        "timestamp",
    )


class ClientPolicyLogViewSet(PolicyLogViewSet):
    queryset = (
        PolicyLog.objects.alias(origin=result_source())
        .filter(origin="client")
        .order_by("-timestamp", "-pk")
    )
