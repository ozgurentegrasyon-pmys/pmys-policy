from datetime import date, datetime, time, timedelta

from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status, viewsets
from django.utils.dateparse import parse_datetime
from django.utils import timezone as djtz
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from django.http import Http404
from django.db.models import Max, Q
from django.db import transaction
from utils.pagination import OptionalPagination
from client.models import Client
from .serializers import (
    ClientLiteSerializer,
    LapsAccessLogSerializer,
    LapsPolicySerializer,
    LapsAssignmentSerializer,
)
from .models import LapsAccessGrant, LapsAccessLog, LapsPolicy, LapsAssignment
from . import services as svc


class ClientsListView(APIView):
    def get(self, request):
        clients = list(
            Client.objects.annotate(last_logged_at=Max("logs__timestamp")).order_by(
                "hostname", "id"
            )
        )
        svc.populate_rotation_status(clients)
        data = ClientLiteSerializer(clients, many=True).data
        return Response(data)


class ClientSecretByKeyView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request, key: str):
        token = request.headers.get("X-LAPS-Grant") or request.query_params.get("grant")
        if not token:
            return Response({"detail": "Parolayı görüntülemek için bir gerekçe girin."}, status=403)
        actor = getattr(request, "pmys_actor", request.user.get_username())
        try:
            client = svc._get_client_by_key(key)
        except ValueError as error:
            return Response({"detail": str(error)}, status=404)
        with transaction.atomic():
            grant = (
                LapsAccessGrant.objects.select_for_update()
                .filter(token=token, client_id=client.pk, actor=actor)
                .first()
            )
            if grant is None or not grant.is_valid():
                return Response(
                    {"detail": "Görüntüleme izni geçersiz veya süresi dolmuş."}, status=403
                )
            context = {
                "actor": actor,
                "reason": grant.reason,
                "ticket": grant.ticket,
                "ip": grant.ip,
                "ua": grant.user_agent,
            }
            try:
                secret = svc.get_secret_for_client(client.pk, context=context)
            except PermissionError as error:
                return Response({"detail": str(error)}, status=403)
            except ValueError as error:
                return Response({"detail": str(error)}, status=404)
            grant.used_at = djtz.now()
            grant.save(update_fields=["used_at"])
        return Response(secret, headers={"Cache-Control": "no-store"})


class ClientRotateByKeyView(APIView):
    def post(self, request, key: str):
        user = getattr(request, "pmys_actor", request.user.get_username())
        try:
            meta = svc.rotate_now_for_machine_key(key, user)
            return Response({"ok": True, "meta": meta}, status=202)
        except ValueError as e:
            return Response({"detail": str(e)}, status=status.HTTP_400_BAD_REQUEST)


class ClientsBulkRotateView(APIView):
    def post(self, request):
        if not isinstance(request.data, dict):
            return Response({"detail": "İstemci listesi bekleniyor."}, status=400)
        keys = (
            request.data.get("keys")
            or request.data.get("uuids")
            or request.data.get("ids")
            or request.data.get("clientIds")
        )
        if (
            not isinstance(keys, list)
            or not keys
            or any(type(key) not in (str, int) for key in keys)
        ):
            return Response({"detail": "Yenileme için en az bir istemci seçin."}, status=400)
        user = getattr(request, "pmys_actor", request.user.get_username())
        ok, errors = svc.bulk_rotate_by_keys(keys, by=user)
        return Response({"ok": ok, "errors": errors}, status=200 if ok else 400)


class ClientHistoryByKeyView(APIView):
    def get(self, request, key: str):
        try:
            return Response(svc.get_history_for_machine_key(key))
        except ValueError as e:
            return Response({"detail": str(e)}, status=404)


class PolicyViewSet(viewsets.ModelViewSet):
    queryset = LapsPolicy.objects.all().order_by("name")
    serializer_class = LapsPolicySerializer
    pagination_class = OptionalPagination


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def client_accounts(request, key: str):
    try:
        c = svc._get_client_by_key(key)
    except ValueError as exc:
        return Response({"detail": str(exc)}, status=404)
    account = svc.rotation_targets([c])[c.pk].account
    return Response([{"account_name": account}] if account else [])


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def client_effective_policy(request, key: str):
    try:
        c = svc._get_client_by_key(key)
    except ValueError as exc:
        return Response({"detail": str(exc)}, status=404)
    target = svc.rotation_targets([c])[c.pk]
    return Response(
        {
            "source": target.source,
            "account": target.account,
            "account_name_override": target.override,
            "policy": LapsPolicySerializer(target.policy).data if target.policy else None,
        }
    )


@api_view(["POST"])
@permission_classes([IsAuthenticated])
@transaction.atomic
def create_assignment(request):
    ser = LapsAssignmentSerializer(data=request.data)
    ser.is_valid(raise_exception=True)
    values = dict(ser.validated_data)
    enabled = values.pop("enabled", True)
    target = {"target_type": values["target_type"], "target_id": values["target_id"]}
    if target["target_type"] == "client":
        if not Client.objects.select_for_update().filter(uuid=target["target_id"]).exists():
            return Response({"detail": "İstemci bulunamadı."}, status=404)
    obj, created = LapsAssignment.objects.update_or_create(**values, defaults={"enabled": enabled})
    if enabled:
        LapsAssignment.objects.filter(**target, enabled=True).exclude(pk=obj.pk).update(
            enabled=False
        )
    return Response(LapsAssignmentSerializer(obj).data, status=201 if created else 200)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_assignments(request):
    qs = LapsAssignment.objects.select_related("policy").order_by("-id")
    return Response(LapsAssignmentSerializer(qs, many=True).data)


@api_view(["DELETE"])
@permission_classes([IsAuthenticated])
def delete_assignment(request, pk: int):
    try:
        LapsAssignment.objects.get(pk=pk).delete()
        return Response({"ok": True})
    except LapsAssignment.DoesNotExist:
        raise Http404


class LogsListView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        qs = LapsAccessLog.objects.select_related("client", "secret").order_by("-created_at", "-id")
        q = request.query_params.get("q")
        action = request.query_params.get("action")
        client = request.query_params.get("client")
        date_from = request.query_params.get("date_from")
        date_to = request.query_params.get("date_to")
        if q:
            qs = qs.filter(
                Q(client__hostname__icontains=q)
                | Q(client__uuid__icontains=q)
                | Q(requested_by__icontains=q)
                | Q(result__icontains=q)
                | Q(account_snapshot__icontains=q)
                | Q(secret__account_name__icontains=q)
                | Q(reason__icontains=q)
                | Q(ticket__icontains=q)
            )
        if action:
            qs = qs.filter(action=action)
        if client:
            client = client.strip()
            matches = Q(client__uuid=client) | Q(client__hostname__iexact=client)
            if client.isascii() and client.isdigit() and len(client) <= 19 and int(client) < 2**63:
                matches |= Q(client_id=int(client))
            qs = qs.filter(matches)

        def boundary(value, *, end=False):
            if not value:
                return None
            if len(value) == 10:
                day = date.fromisoformat(value) + timedelta(days=int(end))
                return djtz.make_aware(datetime.combine(day, time.min))
            stamp = parse_datetime(value)
            if stamp is None:
                raise ValueError
            return stamp if stamp.tzinfo else djtz.make_aware(stamp)

        try:
            dt_from = boundary(date_from)
            dt_to = boundary(date_to, end=True)
            until = boundary(request.query_params.get("until"))
            if (
                dt_from
                and (until or dt_to)
                and (
                    dt_from > (until or dt_to)
                    or (dt_from == (until or dt_to) and (until or len(date_to) == 10))
                )
            ):
                raise ValueError
        except (ValueError, OverflowError):
            return Response({"detail": "Geçerli bir tarih aralığı girin."}, status=400)
        if dt_from:
            qs = qs.filter(created_at__gte=dt_from)
        if until:
            qs = qs.filter(created_at__lt=until)
        elif dt_to:
            key = "created_at__lt" if len(date_to) == 10 else "created_at__lte"
            qs = qs.filter(**{key: dt_to})
        try:
            page = max(1, int(request.query_params.get("page", 1)))
        except ValueError:
            page = 1
        try:
            page_size = min(500, max(1, int(request.query_params.get("page_size", 50))))
        except ValueError:
            page_size = 50
        total = qs.count()
        page = min(page, max(1, (total + page_size - 1) // page_size))
        start = (page - 1) * page_size
        end = start + page_size
        data = LapsAccessLogSerializer(qs[start:end], many=True).data
        return Response({"items": data, "total": total, "page": page, "page_size": page_size})


class GrantCreateView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        if not isinstance(request.data, dict):
            return Response({"detail": "Geçersiz görüntüleme isteği."}, status=400)
        key = request.data.get("client")
        reason = request.data.get("reason", "")
        ticket = request.data.get("ticket", "")
        if not isinstance(reason, str) or not isinstance(ticket, str) or len(ticket.strip()) > 120:
            return Response({"detail": "Gerekçeyi ve talep numarasını kontrol edin."}, status=400)
        reason, ticket = reason.strip(), ticket.strip()
        raw_ttl = request.data.get("ttl", 60)
        if type(raw_ttl) not in (int, str) or not str(raw_ttl).isdecimal() or len(str(raw_ttl)) > 6:
            return Response(
                {"detail": "Süreyi saniye cinsinden tam sayı olarak girin."}, status=400
            )
        ttl = int(raw_ttl)
        if len(reason) < 8:
            return Response({"detail": "Gerekçe en az 8 karakter olmalı."}, status=400)
        try:
            c = svc._get_client_by_key(key)
        except ValueError as e:
            return Response({"detail": str(e)}, status=404)
        actor = getattr(request, "pmys_actor", request.user.get_username())
        ip = request.META.get("REMOTE_ADDR")
        ua = request.META.get("HTTP_USER_AGENT", "")
        g = LapsAccessGrant.objects.create(
            client=c,
            actor=actor,
            reason=reason,
            ticket=ticket,
            ip=ip,
            user_agent=ua,
            expires_at=djtz.now() + djtz.timedelta(seconds=max(10, min(ttl, 300))),
        )
        return Response(
            {"grant": g.token, "expires_in": max(10, min(ttl, 300))},
            status=201,
            headers={"Cache-Control": "no-store"},
        )
