import re
import unicodedata
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from django.db import connections
from django.db.models import Case, CharField, F, Func, Q, TextField, Value, When
from django.db.models.fields.json import KT
from django.db.models.functions import Cast, Concat, Lower, TruncDate, TruncTime
from rest_framework.exceptions import ValidationError
from rest_framework.pagination import PageNumberPagination


ACTION_LABELS = {
    "policy_assigned": "Politika atandı",
    "policy_removed": "Politika kaldırıldı",
    "policy_applied": "Politika uygulandı",
    "policy_failed": "Politika uygulanamadı",
    "policy_reverted": "Politika geri alındı",
    "policy_revert_failed": "Politika geri alınamadı",
    "login": "Oturum bilgileri güncellendi",
    "logout": "Oturum kapatıldı",
    "register": "İstemci kaydedildi",
    "registered": "İstemci kaydedildi",
    "online": "İstemci çevrimiçi",
    "offline": "İstemci çevrimdışı",
    "updated": "İstemci bilgileri güncellendi",
    "connected": "Bağlandı",
    "disconnected": "Bağlantı kesildi",
    "failed": "Başarısız",
}
SCOPE_LABELS = {"users": "Kullanıcı", "groups": "Grup", "organizations": "Kuruluş"}
PRIVATE_KEYS = ("password", "passwd", "secret", "token", "parola", "sifre", "şifre", "private_key")


def without_secrets(value):
    if isinstance(value, dict):
        return {
            key: without_secrets(item)
            for key, item in value.items()
            if not any(word in key.lower() for word in PRIVATE_KEYS)
        }
    if isinstance(value, list):
        return [without_secrets(item) for item in value]
    return value


def normalize(text):
    value = unicodedata.normalize("NFD", text.lower().replace("ı", "i"))
    return "".join(c for c in value if not unicodedata.combining(c))


def search_text(field):
    if field.startswith("details__"):
        return Cast(KT(field), TextField())
    return Cast(F(field), TextField())


def folded(expression, connection):
    if connection.vendor == "sqlite":

        def normalize_sqlite(value):
            decoded = re.sub(
                r"\\u([0-9a-cA-Ce-fE-F][0-9a-fA-F]{3}|[dD][0-7][0-9a-fA-F]{2})",
                lambda match: chr(int(match[1], 16)),
                str(value or ""),
            )
            return normalize(decoded)

        connection.ensure_connection()
        connection.connection.create_function("pmys_fold", 1, normalize_sqlite)
        return Func(expression, function="pmys_fold", output_field=TextField())
    return Lower(
        Func(
            expression,
            Value("ÇçĞğİIıÖöŞşÜüÂâÎîÛû"),
            Value("ccggiiioossuuaaiiuu"),
            function="TRANSLATE",
            output_field=TextField(),
        )
    )


def label(field, names):
    return Case(
        *(When(**{field: code}, then=Value(title)) for code, title in names.items()),
        default=Value(""),
        output_field=CharField(),
    )


def result_source():
    return Case(
        When(details__source="client", then=Value("client")),
        When(details__source="user", then=Value("user")),
        When(
            Q(details__username__isnull=False)
            & ~Q(details__username=None)
            & ~Q(details__username=""),
            then=Value("user"),
        ),
        default=Value("client"),
        output_field=CharField(),
    )


class HistoryPagination(PageNumberPagination):
    def paginate_queryset(self, queryset, request, view=None):
        self.actions = view.available_actions
        return super().paginate_queryset(queryset, request, view)

    def get_page_number(self, request, paginator):
        number = super().get_page_number(request, paginator)
        if str(number).isascii() and str(number).isdigit() and len(str(number)) < 15:
            return min(int(number), paginator.num_pages)
        return number

    def get_paginated_response(self, data):
        response = super().get_paginated_response(data)
        response.data.update(
            actions=self.actions, page=self.page.number, pages=self.page.paginator.num_pages
        )
        return response


class HistoryMixin:
    pagination_class = HistoryPagination
    search_fields = ()
    search_scope = False

    def filter_queryset(self, queryset):
        queryset = super().filter_queryset(queryset)
        if self.action != "list":
            return queryset
        self.available_actions = list(
            queryset.order_by("action").values_list("action", flat=True).distinct()
        )
        action = self.request.query_params.get("action", "")
        query = self.request.query_params.get("q", "").strip()
        if len(query) > 160 or len(action) > 50:
            raise ValidationError("Arama metni çok uzun.")
        if action:
            queryset = queryset.filter(action=action)
        if query:
            parts = [F("action"), Value(" "), label("action", ACTION_LABELS)]
            if self.search_scope:
                parts.extend([Value(" "), label("scope", SCOPE_LABELS)])
            try:
                zone = ZoneInfo(self.request.query_params.get("tz", "UTC"))
            except (ValueError, ZoneInfoNotFoundError, OSError):
                raise ValidationError("Saat dilimi geçersiz.")
            for field in self.search_fields:
                if field in {"timestamp", "created_at"}:
                    parts.extend(
                        [
                            Value(" "),
                            Cast(TruncDate(field, tzinfo=zone), TextField()),
                            Value(" "),
                            Cast(TruncTime(field, tzinfo=zone), TextField()),
                        ]
                    )
                else:
                    parts.extend([Value(" "), search_text(field)])
            text = Concat(*parts, output_field=TextField())
            queryset = queryset.alias(search_text=folded(text, connections[queryset.db]))
            query = re.sub(r"\b(\d{2})[./](\d{2})[./](\d{4})\b", r"\3-\2-\1", query)
            for term in normalize(query).split():
                queryset = queryset.filter(search_text__contains=term)
        return queryset
