from utils.logs import HistoryMixin
from rest_framework import mixins, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from integration.models import AgentTask
from integration.tasks import sync_policies
from .models import Client, ClientLog
from .serializers import ClientSerializer, ClientLogSerializer
from django.db.models import OuterRef, Q, Subquery


class ClientViewSet(
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    mixins.UpdateModelMixin,
    viewsets.GenericViewSet,
):
    latest = AgentTask.objects.filter(client_id=OuterRef("pk"), action="apply_policies").order_by(
        "-created_at", "-pk"
    )
    queryset = (
        Client.objects.annotate(
            policy_status=Subquery(latest.values("status")[:1]),
            policy_task_id=Subquery(latest.values("pk")[:1]),
        )
        .prefetch_related("users_logged_in", "policies__policy_type")
        .order_by("hostname", "pk")
    )
    serializer_class = ClientSerializer

    def perform_update(self, serializer):
        client = serializer.save()
        serializer.instance = self.get_queryset().get(pk=client.pk)

    @action(detail=True, methods=["post"], url_path="retry-policies")
    def retry_policies(self, request, pk=None):
        if not isinstance(request.data, dict) or not isinstance(request.data.get("task_id"), str):
            return Response({"detail": "Görev numarası gerekli."}, status=400)
        task = sync_policies(self.get_object(), retry_id=request.data["task_id"])
        if task is None:
            return Response(
                {"detail": "Görev veya atamalar değişti. Listeyi yenileyin."}, status=409
            )
        return Response({"task_id": str(task.pk)}, status=202)


class ClientLogViewSet(HistoryMixin, viewsets.ReadOnlyModelViewSet):
    search_fields = (
        "client__hostname",
        "client__uuid",
        "details__policy_name",
        "details__policy_type",
        "details__message",
        "details__users",
        "details__previous_users",
        "details__ip",
        "details__ip_address",
        "timestamp",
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
