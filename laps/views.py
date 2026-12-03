from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status, viewsets
from django.utils.dateparse import parse_datetime
from django.utils import timezone as djtz
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from django.http import HttpResponseBadRequest, Http404
from django.db.models import Q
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
        qs = Client.objects.all().order_by("hostname")
        data = ClientLiteSerializer(qs, many=True).data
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
        except Exception as e:
            return Response({"detail": str(e)}, status=status.HTTP_400_BAD_REQUEST)


class ClientsBulkRotateView(APIView):
    def post(self, request):
        keys = (
            request.data.get("keys")
            or request.data.get("uuids")
            or request.data.get("ids")
            or request.data.get("clientIds")
        )
        if not isinstance(keys, list) or not keys:
            return Response({"detail": "keys (list) gerekli"}, status=400)
        user = getattr(request, "pmys_actor", request.user.get_username())
        ok, errors = svc.bulk_rotate_by_keys(keys, by=user)
        return Response({"ok": ok, "errors": errors}, status=200 if ok else 400)


class ClientHistoryByKeyView(APIView):
    def get(self, request, key: str):
        try:
            return Response(svc.get_history_for_machine_key(key))
        except Exception as e:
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
        uuid = c.uuid
    except Exception:
        return Response([], status=200)
    qs = LapsAssignment.objects.filter(enabled=True).filter(Q(target_type="client", target_id=uuid))
    names = []
    for a in qs:
        names.append(a.account_name_override or a.policy.account_name or "Administrator")
    out, seen = ([], set())
    for n in names:
        if n not in seen:
            out.append({"account_name": n})
            seen.add(n)
    if not out:
        out = [{"account_name": "Administrator"}]
    return Response(out)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def client_effective_policy(request, key: str):
    try:
        c = svc._get_client_by_key(key)
    except Exception:
        return Response({"source": None, "policy": None}, status=200)
    pol = svc.resolve_policy_for_client(c)
    if pol:
        return Response({"source": None, "policy": LapsPolicySerializer(pol).data})
    return Response({"source": None, "policy": None})


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def create_assignment(request):
    ser = LapsAssignmentSerializer(data=request.data)
    if not ser.is_valid():
        return HttpResponseBadRequest(ser.errors)
    obj = ser.save()
    return Response(LapsAssignmentSerializer(obj).data, status=201)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def list_assignments(request):
    qs = LapsAssignment.objects.all().order_by("-id")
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
        qs = LapsAccessLog.objects.select_related("client", "secret").order_by("-created_at")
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
                | Q(secret__account_name__icontains=q)
            )
        if action:
            qs = qs.filter(action=action)
        if client:
            try:
                qs = qs.filter(client_id=int(client))
            except ValueError:
                qs = qs.filter(Q(client__uuid=client) | Q(client__hostname__iexact=client))

        def _to_dt(s):
            if not s:
                return None
            dt = parse_datetime(s)
            if dt:
                return dt if dt.tzinfo else djtz.make_aware(dt)
            try:
                from datetime import datetime

                dt = datetime.strptime(s, "%Y-%m-%d")
                return djtz.make_aware(dt)
            except Exception:
                return None

        dt_from = _to_dt(date_from)
        dt_to = _to_dt(date_to)
        if dt_from:
            qs = qs.filter(created_at__gte=dt_from)
        if dt_to:
            qs = qs.filter(created_at__lte=dt_to)
        try:
            page = max(1, int(request.query_params.get("page", 1)))
        except ValueError:
            page = 1
        try:
            page_size = min(500, max(1, int(request.query_params.get("page_size", 50))))
        except ValueError:
            page_size = 50
        total = qs.count()
        start = (page - 1) * page_size
        end = start + page_size
        data = LapsAccessLogSerializer(qs[start:end], many=True).data
        return Response({"items": data, "total": total, "page": page, "page_size": page_size})


class GrantCreateView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        key = request.data.get("client")
        reason = (request.data.get("reason") or "").strip()
        ticket = (request.data.get("ticket") or "").strip()
        try:
            ttl = int(request.data.get("ttl") or 60)
        except (TypeError, ValueError, OverflowError):
            return Response(
                {"detail": "Süreyi saniye cinsinden tam sayı olarak girin."}, status=400
            )
        if len(reason) < 8:
            return Response({"detail": "Gerekçe en az 8 karakter olmalı."}, status=400)
        try:
            c = svc._get_client_by_key(key)
        except Exception as e:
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
            {"grant": g.token, "expires_in": (g.expires_at - djtz.now()).seconds}, status=201
        )
