from utils.logs import HistoryMixin
from rest_framework import viewsets
from .models import Client, ClientLog
from .serializers import ClientSerializer, ClientLogSerializer
from django.db.models import Q


class ClientViewSet(viewsets.ModelViewSet):
    queryset = Client.objects.prefetch_related("users_logged_in", "policies__policy_type").order_by(
        "hostname", "pk"
    )
    serializer_class = ClientSerializer
    http_method_names = ["get", "put", "patch", "head", "options"]


class ClientLogViewSet(HistoryMixin, viewsets.ReadOnlyModelViewSet):
    search_fields = (
        "client__hostname", "client__uuid", "details__policy_name", "details__policy_type",
        "details__message", "details__users", "details__previous_users", "details__ip",
        "details__ip_address", "timestamp",
    )
    queryset = (
        ClientLog.objects.select_related("client")
        .exclude(Q(action="policy_assigned") | Q(action="policy_removed"))
        .order_by("-timestamp", "-pk")
    )
    serializer_class = ClientLogSerializer


class ClientPolicyAssignmentLogViewSet(ClientLogViewSet):
    queryset = (
        ClientLog.objects.select_related("client")
        .filter(Q(action="policy_assigned") | Q(action="policy_removed"))
        .order_by("-timestamp", "-pk")
    )
    serializer_class = ClientLogSerializer
