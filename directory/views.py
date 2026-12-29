import json
import logging
from cryptography.fernet import InvalidToken
from typing import Tuple
from django.conf import settings
from django.http import HttpResponse
from rest_framework.exceptions import ValidationError
from user.models import User
from .sync import full_sync
from .revision import entry_revision, for_display, verify_revision
from .write import (
    Directory,
    DirectoryConflict,
    check_group_members,
    checked_uid,
    editing,
    parent_dn,
    set_directory_password,
)
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import APIView
from . import exporters
from . import services as svc
from .serializers import (
    ValidateRequestSerializer,
    ApplyRequestSerializer,
    ImportPayloadSerializer,
    ImportUserSerializer,
)
from .services_import import compute_plan, apply_plan, preview
from .files import invalid, read_file, normalize_payload
from .signer import sign_plan, unsign_plan
from .utils import b64d
from .ldap_client import LDAPUnavailable

logger = logging.getLogger(__name__)


def _find_scope(tree_data: dict, kind: str, dn: str | None) -> Tuple[dict | None, str | None]:
    if kind == "domain":
        scope_name = tree_data.get("domain", "export")
        try:
            scope_short = scope_name.split(",")[0].split("=")[1]
        except Exception:
            scope_short = scope_name
        return (tree_data, scope_short)
    for o in tree_data.get("organizations", []):
        if kind == "organization" and o.get("dn") == dn:
            return (o, o.get("name", "org"))
        if kind == "group":
            for g in o.get("groups", []):
                if g.get("dn") == dn:
                    return (
                        {"group": g, "organization": o["dn"], "domain": tree_data.get("domain")},
                        g.get("name", "group"),
                    )
        if kind == "user":
            for u in o.get("users", []):
                if u.get("dn") == dn:
                    return (
                        {"user": u, "organization": o["dn"], "domain": tree_data.get("domain")},
                        u.get("uid", "user"),
                    )
    return (None, None)


class DirectoryView(APIView):
    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if request.method in ("POST", "PUT", "DELETE") and not isinstance(request.data, dict):
            invalid("Dizin kaydı için geçerli bir nesne gönderin.")


def current_entry(request, directory, b64dn, kind):
    entry = directory.require(b64d(b64dn), kind)
    verify_revision(request.data, entry_revision(entry))
    return entry


class TreeView(DirectoryView):
    def get(self, request):
        tree = svc.load_tree(with_identity=True)
        organizations = []
        for item in tree["organizations"]:
            org = for_display(item)
            for key in ("groups", "users"):
                org[key] = [for_display(entry) for entry in item[key]]
            organizations.append(org)
        return Response({**tree, "organizations": organizations})


class OrganizationsView(DirectoryView):
    def post(self, request):
        name = _container_name(request.data, "organization")
        with editing() as undo:
            dn = svc.create_organization(name, request.data.get("description") or "")
            undo.callback(svc.delete_organization, dn)
            full_sync()
        return Response({"dn": dn}, status=201)


class OrganizationDetailView(DirectoryView):
    def put(self, request, b64dn: str):
        with editing() as undo:
            directory = Directory()
            entry = current_entry(request, directory, b64dn, "organization")
            dn = svc.update_organization(
                entry["dn"],
                _container_name(request.data, "organization", False),
                request.data.get("description"),
            )
            undo.callback(svc.update_organization, dn, entry["name"], entry["description"])
            full_sync()
        return Response({"ok": True, "dn": dn})

    def delete(self, request, b64dn: str):
        with editing():
            directory = Directory()
            entry = current_entry(request, directory, b64dn, "organization")
            full_sync(organizations=directory.without(entry))
            svc.delete_organization(entry["dn"])
        return Response(status=204)


class GroupsView(DirectoryView):
    def post(self, request):
        with editing() as undo:
            directory = Directory()
            org = directory.require(request.data.get("organizationDn"), "organization")
            name = _container_name(request.data, "group")
            dn = svc.create_group(org["dn"], name, request.data.get("description") or "")
            undo.callback(svc.delete_group, dn)
            full_sync()
        return Response({"dn": dn}, status=201)


class GroupDetailView(DirectoryView):
    def put(self, request, b64dn: str):
        with editing() as undo:
            directory = Directory()
            entry = current_entry(request, directory, b64dn, "group")
            old_parent = parent_dn(entry["dn"])
            org = directory.require(request.data.get("organizationDn", old_parent), "organization")
            dn = svc.update_group(
                entry["dn"],
                _container_name(request.data, "group", False),
                request.data.get("description"),
                org["dn"],
            )
            undo.callback(svc.update_group, dn, entry["name"], entry["description"], old_parent)
            full_sync()
        return Response({"ok": True, "dn": dn})

    def delete(self, request, b64dn: str):
        with editing():
            directory = Directory()
            entry = current_entry(request, directory, b64dn, "group")
            check_group_members(entry)
            full_sync(organizations=directory.without(entry))
            svc.delete_group(entry["dn"])
        return Response(status=204)


def _container_name(data, kind, required=True):
    if "description" in data and not isinstance(data["description"], str):
        invalid("Açıklama metin olmalıdır.")
    if not required and "name" not in data:
        return None
    name = data.get("name")
    limit = 255 if kind == "organization" else 150
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > limit:
        invalid(f"Ad 1 ile {limit} karakter arasında olmalıdır.")
    return name.strip()


def _user_fields(data):
    if not isinstance(data, dict):
        invalid("Kullanıcı bilgisi geçersiz.")
    form = ImportUserSerializer(data=data, partial=True)
    form.is_valid(raise_exception=True)
    return form.validated_data


class UsersView(DirectoryView):
    def post(self, request):
        data = request.data
        user = _user_fields(data.get("user") or {})
        if not user.get("uid"):
            raise ValidationError({"uid": "Kullanıcı adını girin."})
        checked_uid(user["uid"])
        with editing() as undo:
            directory = Directory()
            org = directory.require(data.get("organizationDn"), "organization")["dn"]
            if (
                user["uid"].casefold() in directory.users
                or User.objects.filter(username__iexact=user["uid"]).exists()
            ):
                raise DirectoryConflict(
                    "Bu kullanıcı adı kullanılıyor. Mevcut kullanıcının Politika kaydını düzenleyin."
                )
            groups = directory.group_dns(data.get("groupDns", []))
            primary = (
                directory.require(data["groupDn"], "group")["dn"] if data.get("groupDn") else None
            )
            if primary and parent_dn(primary).casefold() != org.casefold():
                raise ValidationError({"groupDn": "Birincil grup seçilen kuruluşta olmalıdır."})
            if not primary:
                primary = next(
                    (g for g in groups if parent_dn(g).casefold() == org.casefold()), None
                )
            dn = svc.create_user(org, user, primary_group_dn=primary)
            undo.callback(svc.delete_user, dn)
            for group in groups:
                if group != primary:
                    svc.add_membership(dn, group, user["uid"])
            full_sync()
        result = {"dn": dn}
        if user.get("userPassword"):
            result["password_set"] = True
        return Response(result, status=201)


class UserDetailView(DirectoryView):
    def put(self, request, b64dn: str):
        data = _user_fields(request.data)
        if "organizationDn" in request.data:
            data["organizationDn"] = request.data["organizationDn"]
        with editing() as undo:
            directory = Directory()
            entry = current_entry(request, directory, b64dn, "user")
            requested_org = data.get("organizationDn", directory.organization_of(entry)["dn"])
            org = directory.require(requested_org, "organization")
            groups = directory.group_dns(data["groupDns"]) if "groupDns" in data else None
            fields = {
                k: data[k]
                for k in (
                    "isActive",
                    "givenName",
                    "sn",
                    "mail",
                    "phone",
                    "uidNumber",
                    "gidNumber",
                    "homeDirectory",
                    "loginShell",
                )
                if k in data
            }
            uid = data.get("uid", entry["uid"])
            if (
                uid != entry["uid"]
                and User.objects.filter(username__iexact=uid)
                .exclude(username=entry["uid"])
                .exists()
            ):
                raise DirectoryConflict("Bu kullanıcı adı Politika’da kullanılıyor.")
            dn = directory.edited_user(undo, entry, uid, org["dn"], groups, fields)
            full_sync()
            result = {"ok": True, "dn": dn}
            if data.get("userPassword"):
                set_directory_password(dn, data["userPassword"])
                result["password_set"] = True
        return Response(result)

    def delete(self, request, b64dn: str):
        with editing():
            directory = Directory()
            entry = current_entry(request, directory, b64dn, "user")
            full_sync(organizations=directory.without(entry))
            svc.delete_user(entry["dn"])
        return Response(status=204)


class UserMoveView(DirectoryView):
    def post(self, request, b64dn: str):
        with editing() as undo:
            directory = Directory()
            entry = current_entry(request, directory, b64dn, "user")
            group = directory.require(request.data.get("toGroupDn"), "group")["dn"]
            memberships = directory.membership(entry) - {parent_dn(entry["dn"])}
            memberships.add(group)
            dn = directory.edited_user(
                undo, entry, entry["uid"], parent_dn(group), memberships, {}, preferred_parent=group
            )
            full_sync()
        return Response({"ok": True, "dn": dn})


class UserActiveView(DirectoryView):
    def post(self, request, b64dn: str):
        active = request.data.get("active")
        if request.data.get("method") not in (None, "shadow", "ppolicy"):
            invalid("Geçerli bir kilitleme yöntemi seçin.")
        if not isinstance(active, bool):
            raise ValidationError({"active": "Geçerli bir hesap durumu seçin."})
        with editing() as undo:
            entry = current_entry(request, Directory(), b64dn, "user")
            svc.set_user_active(entry["dn"], active, method=request.data.get("method"))
            undo.callback(
                svc.set_user_active, entry["dn"], entry["isActive"], request.data.get("method")
            )
            full_sync()
        return Response({"ok": True})


class ExportView(DirectoryView):
    renderer_classes = (JSONRenderer,)

    def _detect_format(self, request, kwargs):
        for key in ("file_format", "fmt", "format"):
            v = request.GET.get(key)
            if v:
                return v.lower()
        fmt_kw = kwargs.get("format") if kwargs and isinstance(kwargs, dict) else None
        if fmt_kw:
            return str(fmt_kw).lower()
        return request.GET.get("format", "json").lower()

    def get(self, request, *args, **kwargs):
        fmt = self._detect_format(request, kwargs)
        kind = request.GET.get("kind", request.query_params.get("kind", "domain"))
        dn_b64 = request.GET.get("dn_b64") or request.query_params.get("dn_b64")
        dn = b64d(dn_b64) if dn_b64 else None
        try:
            tree_data = svc.load_tree()
        except LDAPUnavailable:
            raise
        except Exception:
            logger.exception("LDAP kayıtları dışa aktarılamadı")
            return Response({"detail": "LDAP ağacı yüklenemedi."}, status=500)
        scope_data, scope_name = _find_scope(tree_data, kind, dn)
        if scope_data is None:
            return Response(
                {
                    "detail": "Kapsam bulunamadı",
                    "requested": {"kind": kind, "dn_b64": dn_b64, "dn_decoded": dn},
                },
                status=404,
            )
        safe_name = (
            "".join((c for c in str(scope_name) if c.isalnum() or c in ("-", "_"))).strip()
            or "export"
        )
        filename_base = f"ldap_export_{kind}_{safe_name}"
        try:
            if fmt == "json":
                return Response(scope_data)
            elif fmt == "ldif":
                schema_type = (
                    getattr(settings, "LDAP_API", {}).get("GROUP_SCHEMA", "both")
                    if hasattr(settings, "LDAP_API")
                    else "both"
                )
                ldif_content = exporters.generate_ldif(scope_data, kind, schema_type)
                ldif_bytes = (
                    ldif_content.encode("utf-8")
                    if isinstance(ldif_content, str)
                    else bytes(ldif_content)
                )
                resp = HttpResponse(ldif_bytes, content_type="text/ldif; charset=utf-8")
                resp["Content-Disposition"] = f'attachment; filename="{filename_base}.ldif"'
                resp["Access-Control-Expose-Headers"] = "Content-Disposition"
                return resp
            elif fmt == "pdf":
                pdf_buf = exporters.generate_pdf(scope_data, kind)
                pdf_bytes = pdf_buf.getvalue() if hasattr(pdf_buf, "getvalue") else bytes(pdf_buf)
                resp = HttpResponse(pdf_bytes, content_type="application/pdf")
                resp["Content-Disposition"] = f'attachment; filename="{filename_base}.pdf"'
                resp["Access-Control-Expose-Headers"] = "Content-Disposition"
                return resp
            return Response({"detail": "Geçersiz format. json/ldif/pdf"}, status=400)
        except Exception:
            logger.exception("LDAP dosyası oluşturulamadı")
            return Response({"detail": "Dışa aktarma dosyası oluşturulamadı."}, status=500)


def _actor(request):
    return getattr(request, "pmys_actor", request.user.get_username())


def _open_token(request, token, purpose):
    try:
        data = unsign_plan(token)
    except (InvalidToken, ValueError, TypeError):
        invalid("Önizleme geçersiz veya süresi dolmuş. Dosyayı yeniden doğrulayın.")
    if data.get("actor") != _actor(request) or data.get("purpose") != purpose:
        invalid("Dosyayı kendi oturumunuzda yeniden doğrulayın.")
    return data


def _payload(request, data):
    if "file" in request.FILES:
        return read_file(request.FILES["file"])
    if data.get("jobId"):
        return _open_token(request, data["jobId"], "upload")["payload"]
    payload = data.get("payload")
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except (TypeError, ValueError):
            invalid("JSON dosyası okunamadı.")
    return normalize_payload(payload)


class ImportUploadView(DirectoryView):
    def post(self, request):
        payload = _payload(request, request.data)
        job = sign_plan({"actor": _actor(request), "purpose": "upload", "payload": payload})
        return Response({"jobId": job}, status=201)


class ImportValidateView(DirectoryView):
    def post(self, request):
        form = ValidateRequestSerializer(data=request.data)
        form.is_valid(raise_exception=True)
        data = form.validated_data
        payload = ImportPayloadSerializer(data=_payload(request, data))
        if not payload.is_valid():
            invalid(
                "Dosyadaki kayıtları kontrol edin. Kuruluş, grup, kullanıcı adları ve numaraları geçerli olmalıdır."
            )
        plan = compute_plan(payload.validated_data, Directory(), data.get("options", {}))
        result = preview(plan)
        if result["canApply"]:
            result["applyToken"] = sign_plan(
                {"actor": _actor(request), "purpose": "apply", "plan": plan}
            )
        return Response(result)


class ImportApplyView(DirectoryView):
    def post(self, request):
        form = ApplyRequestSerializer(data=request.data)
        form.is_valid(raise_exception=True)
        plan = _open_token(request, form.validated_data["applyToken"], "apply")["plan"]
        if plan["blockers"] or not plan["changes"]:
            invalid("Uygulanabilecek değişiklik yok.")
        with editing() as undo:
            results = apply_plan(plan, Directory(), undo)
            full_sync()
        return Response(
            {"results": results, "summary": {"succeeded": len(results), "failed": 0, "skipped": 0}}
        )


class NextIdsView(DirectoryView):
    def get(self, request):
        org_dn = request.query_params.get("orgDn")
        group_dn = request.query_params.get("groupDn")
        if not org_dn:
            return Response({"detail": "orgDn zorunlu"}, status=400)
        try:
            data = svc.suggest_ids(org_dn, group_dn or None)
            return Response(data)
        except LDAPUnavailable:
            raise
        except Exception:
            logger.exception("LDAP numaraları alınamadı")
            return Response({"detail": "Kullanıcı ve grup numaraları alınamadı."}, status=500)
