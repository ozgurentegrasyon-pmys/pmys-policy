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


class ClientLogViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = (
        ClientLog.objects.select_related("client")
        .exclude(Q(action="policy_assigned") | Q(action="policy_removed"))
        .order_by("-timestamp")
    )
    serializer_class = ClientLogSerializer


class ClientPolicyAssignmentLogViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = (
        ClientLog.objects.select_related("client")
        .filter(Q(action="policy_assigned") | Q(action="policy_removed"))
        .order_by("-timestamp")
    )
    serializer_class = ClientLogSerializer
