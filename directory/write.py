from contextlib import ExitStack, contextmanager

from django.db import transaction
from ldap3 import BASE
from ldap3.utils.dn import safe_rdn
from rest_framework.exceptions import APIException, ValidationError

from user.models import Group, Organization, User
from . import services
from .ldap_client import LDAPUnavailable, ldap_conn
from .models import DirectoryUserOrigin
from .sync import full_sync, lock_source, source_key, validate_identities


class DirectoryConflict(APIException):
    status_code = 409
    default_detail = "Kayıt başka bir dizin nesnesine ait. Dizin kayıtlarını kontrol edin."


def parent_dn(dn):
    return dn[len(safe_rdn(dn)[0]) + 1 :]


def identity(dn):
    with ldap_conn() as c:
        c.search(dn, "(objectClass=*)", BASE, attributes=["entryUUID"])
        if not c.entries or c.result["result"] != 0:
            raise LDAPUnavailable()
        key = str(services._attr(c.entries[0], "entryUUID", "") or "")
        if not key:
            raise LDAPUnavailable()
        return key


@contextmanager
def editing():
    try:
        with ExitStack() as undo:
            with transaction.atomic():
                lock_source(source_key())
                yield undo
            undo.pop_all()
    except ValueError as error:
        detail = error.args[0] if error.args else None
        if isinstance(detail, dict):
            code = detail.get("result")
            if code == 68:
                raise DirectoryConflict("Bu ad dizinde zaten kullanılıyor.") from None
            if code == 66:
                raise DirectoryConflict(
                    "İçinde kayıt bulunan grup veya kuruluş silinemez."
                ) from None
            raise ValidationError({"detail": "Dizin değişikliği kabul etmedi."}) from None
        raise ValidationError({"detail": str(error)}) from None


def checked_uid(uid):
    if (
        not isinstance(uid, str)
        or not uid.strip()
        or len(uid) > 150
        or "/" in uid
        or any(ord(c) < 32 for c in uid)
    ):
        raise ValidationError({"username": "Geçerli bir kullanıcı adı girin."})
    return uid


class Directory:
    def __init__(self):
        self.source = source_key()
        organizations = services.load_tree(with_identity=True)["organizations"]
        validate_identities(organizations)
        self.snapshot = organizations
        self.organizations = {o["entryUUID"]: o for o in organizations}
        self.groups = {g["entryUUID"]: g for o in organizations for g in o["groups"]}
        self.users = {u["uid"].casefold(): u for o in organizations for u in o["users"]}
        self.by_dn = {
            e["dn"].casefold(): e
            for e in [*self.organizations.values(), *self.groups.values(), *self.users.values()]
        }
        if sum(len(o["users"]) for o in organizations) != len(self.users):
            raise DirectoryConflict("Dizinde aynı kullanıcı adına sahip birden fazla kayıt var.")

    def without(self, entry):
        return [
            {
                **org,
                "users": [user for user in org["users"] if user is not entry],
                "groups": [group for group in org["groups"] if group is not entry],
            }
            for org in self.snapshot
            if org is not entry
        ]

    def require(self, dn, kind):
        entry = self.by_dn.get(str(dn or "").casefold())
        marker = {"organization": "groups", "group": "members", "user": "uid"}[kind]
        if not entry or marker not in entry or (kind == "organization" and "users" not in entry):
            raise ValidationError({"detail": "Dizin kaydı bulunamadı."})
        return entry

    def group_dns(self, values):
        if not isinstance(values, list):
            raise ValidationError({"groupDns": "Grup listesi bekleniyor."})
        return list(dict.fromkeys(self.require(dn, "group")["dn"] for dn in values))

    def organization_of(self, entry):
        return next(org for org in self.organizations.values() if entry in org["users"])

    def container(self, row):
        if not row or row.directory_source != self.source:
            raise DirectoryConflict("Önce kuruluşu veya grubu Politika ekranında dizine kaydedin.")
        collection = self.groups if isinstance(row, Group) else self.organizations
        entry = collection.get(row.directory_key)
        if not entry:
            raise DirectoryConflict("Kayıt artık bağlı olduğu dizinde bulunmuyor.")
        return entry

    def account(self, row, original_uid, *, retiring=False):
        origin = DirectoryUserOrigin.objects.filter(user=row).first()
        entry = self.users.get(original_uid.casefold())
        if not origin:
            if entry:
                raise DirectoryConflict("Aynı kullanıcı adı dizinde başka bir kayda ait.")
            return None
        if (
            retiring
            and not row.is_active
            and not entry
            and origin.source == self.source
            and origin.entry_uuid
            and all(u["entryUUID"] != origin.entry_uuid for u in self.users.values())
        ):
            return None
        if (
            origin.source != self.source
            or not entry
            or (origin.entry_uuid and origin.entry_uuid != entry["entryUUID"])
        ):
            raise DirectoryConflict("Politika kullanıcısının bağlı olduğu dizin kaydı değişmiş.")
        return entry

    def membership(self, entry):
        dn, uid = entry["dn"].casefold(), entry["uid"]
        return {
            g["dn"]
            for g in self.groups.values()
            if dn in {m.casefold() for m in g["members"]} or uid in g["memberUids"]
        }

    def primary_group_change(self, entry, membership, selected, parent, fields):
        current = entry.get("gidNumber")
        if current is None or (
            fields.get("gidNumber") is not None and str(fields["gidNumber"]) != str(current)
        ):
            return {}

        def group_number(dn):
            return self.by_dn[dn.casefold()].get("gidNumber")

        if not any(str(group_number(dn)) == str(current) for dn in membership - selected):
            return {}
        for dn in sorted(selected, key=lambda value: (value != parent, value)):
            number = group_number(dn)
            if number is not None:
                return {"gidNumber": int(number)}
        return {"gidNumber": services._next_number("gidNumber")}

    def edited_user(self, undo, entry, uid, org_dn, groups, fields, preferred_parent=None):
        uid = checked_uid(uid)
        old_dn = entry["dn"]
        old_uid = entry["uid"]
        old_parent = parent_dn(old_dn)
        membership = self.membership(entry)
        selected = membership if groups is None else set(groups)
        desired_parent = org_dn
        if old_parent.casefold() == org_dn.casefold() or (
            old_parent in selected and parent_dn(old_parent).casefold() == org_dn.casefold()
        ):
            desired_parent = old_parent
        else:
            desired_parent = next(
                (g for g in sorted(selected) if parent_dn(g).casefold() == org_dn.casefold()),
                org_dn,
            )
        parent = preferred_parent or desired_parent
        fields = {
            **fields,
            **self.primary_group_change(entry, membership, selected, parent, fields),
        }
        new_dn = services.user_dn(uid, parent)
        if new_dn != old_dn:
            if uid.casefold() != old_uid.casefold() and uid.casefold() in self.users:
                raise DirectoryConflict("Bu kullanıcı adı dizinde kullanılıyor.")
            for group in membership:
                services.remove_membership(old_dn, group, old_uid)
                undo.callback(services.add_membership, old_dn, group, old_uid)
            rename(old_dn, new_dn)
            undo.callback(rename, new_dn, old_dn)
            membership = set()
        for group in membership - selected:
            services.remove_membership(new_dn, group, uid)
            undo.callback(services.add_membership, new_dn, group, uid)
        for group in selected - membership:
            services.add_membership(new_dn, group, uid)
            undo.callback(services.remove_membership, new_dn, group, uid)
        if "isActive" in fields and fields["isActive"] != entry["isActive"]:
            services.set_user_active(new_dn, fields["isActive"])
            undo.callback(services.set_user_active, new_dn, entry["isActive"])
        if "sn" in fields and not fields["sn"]:
            fields["sn"] = uid
        if "homeDirectory" in fields and not fields["homeDirectory"]:
            fields["homeDirectory"] = f"/home/{uid}"
        updates = {k: v for k, v in fields.items() if k != "isActive" and v != entry.get(k)}
        if "givenName" in updates or "sn" in updates:
            updates.setdefault("givenName", entry["givenName"])
            updates.setdefault("sn", entry["sn"] or uid)
        if updates:
            services.update_user(new_dn, updates)
            old = {k: entry.get(k) for k in updates if k != "userPassword"}
            undo.callback(services.update_user, new_dn, old)
        return new_dn


def rename(old_dn, new_dn):
    current_parent, target_parent = parent_dn(old_dn), parent_dn(new_dn)
    with ldap_conn() as c:
        if not c.modify_dn(
            old_dn,
            safe_rdn(new_dn)[0],
            True,
            target_parent if target_parent != current_parent else None,
        ):
            raise ValueError(c.result)


def save_container(directory, undo, row):
    entry = directory.container(row) if row.directory_source else None
    if isinstance(row, Group):
        org = directory.container(row.organization)
        if entry and (row.name, row.description, org["dn"]) == (
            entry["name"],
            entry["description"],
            parent_dn(entry["dn"]),
        ):
            return entry["dn"]
        if entry:
            result = services.update_group(entry["dn"], row.name, row.description, org["dn"])
            undo.callback(
                services.update_group,
                result,
                entry["name"],
                entry["description"],
                parent_dn(entry["dn"]),
            )
        else:
            result = services.create_group(org["dn"], row.name, row.description)
            undo.callback(services.delete_group, result)
    elif entry and (row.name, row.description) == (entry["name"], entry["description"]):
        return entry["dn"]
    elif entry:
        result = services.update_organization(entry["dn"], row.name, row.description)
        undo.callback(services.update_organization, result, entry["name"], entry["description"])
    else:
        result = services.create_organization(row.name, row.description)
        undo.callback(services.delete_organization, result)
    if not entry:
        row.directory_source = directory.source
        row.directory_key = identity(result)
        row.save(update_fields=["directory_source", "directory_key"])
    return result


def set_directory_password(dn, password):
    try:
        services.update_user(dn, {"userPassword": password})
    except ValueError:
        raise ValidationError({"userPassword": "LDAP sunucusu parolayı kabul etmedi."}) from None


def save_user(directory, undo, row, original_uid, groups, *, preserve_profile=False):
    checked_uid(row.username)
    source_org = directory.container(row.organization)
    entry = directory.account(row, original_uid)
    if entry and preserve_profile:
        return entry["dn"]
    group_dns = [directory.container(g)["dn"] for g in groups]
    fields = {
        "givenName": row.first_name,
        "sn": row.last_name or row.username,
        "mail": row.email,
        "isActive": row.is_active,
    }
    if entry:
        return directory.edited_user(undo, entry, row.username, source_org["dn"], group_dns, fields)
    if row.username.casefold() in directory.users:
        raise DirectoryConflict("Aynı kullanıcı adı dizinde başka bir kayda ait.")
    primary = next(
        (g for g in group_dns if parent_dn(g).casefold() == source_org["dn"].casefold()), None
    )
    dn = services.create_user(source_org["dn"], dict(fields, uid=row.username), primary)
    undo.callback(services.delete_user, dn)
    for group in group_dns:
        if group != primary:
            services.add_membership(dn, group, row.username)
    DirectoryUserOrigin.objects.create(user=row, source=directory.source, entry_uuid=identity(dn))
    return dn


def save_policy_record(serializer):
    password = serializer.validated_data.pop("userPassword", None)
    preserve_profile = isinstance(serializer.instance, User) and set(serializer.validated_data) <= {
        "policies",
        "last_login",
    }
    if preserve_profile and not password:
        return serializer.save()
    with editing() as undo:
        directory = Directory()
        model = serializer.Meta.model
        old = serializer.instance
        if old:
            old = model.objects.select_for_update().get(pk=old.pk)
            serializer.instance = old
        was_local = bool(old and model in (Group, Organization) and not old.directory_source)
        old_uid = old.username if model is User and old else None
        if model is User:
            if "organization" in serializer.validated_data:
                org = serializer.validated_data["organization"]
            else:
                org = old.organization if old else None
            groups = serializer.validated_data.get("groups")
            if org is None:
                desired = groups if groups is not None else old.groups.all() if old else []
                orgs = {g.organization_id for g in desired}
                if None not in orgs and len(orgs) == 1:
                    org = Organization.objects.get(pk=orgs.pop())
            if org is None:
                raise ValidationError({"organization": "Kullanıcının kuruluşunu seçin."})
            row = serializer.save(organization=org)
            dn = save_user(
                directory,
                undo,
                row,
                old_uid or row.username,
                list(row.groups.order_by("id")),
                preserve_profile=preserve_profile,
            )
        else:
            if model is Group and not serializer.validated_data.get(
                "organization", old.organization if old else None
            ):
                raise ValidationError({"organization": "Grubun kuruluşunu seçin."})
            row = serializer.save()
            dn = save_container(directory, undo, row)
            if model is Group and ("users" in serializer.validated_data or not old or was_local):
                directory = Directory()
                members = set(row.users.values_list("id", flat=True))
                entry = directory.container(row)
                current = [
                    u for u in directory.users.values() if entry["dn"] in directory.membership(u)
                ]
                for account in current:
                    if User.objects.filter(pk__in=members, username=account["uid"]).exists():
                        continue
                    desired = directory.membership(account) - {dn}
                    directory.edited_user(
                        undo,
                        account,
                        account["uid"],
                        directory.organization_of(account)["dn"],
                        desired,
                        {},
                    )
                for user in row.users.select_related("organization").order_by("id"):
                    account = directory.account(user, user.username)
                    if account:
                        if dn not in directory.membership(account):
                            services.add_membership(account["dn"], dn, user.username)
                            undo.callback(
                                services.remove_membership, account["dn"], dn, user.username
                            )
                    else:
                        if not user.organization_id:
                            user.organization = row.organization
                            user.save(update_fields=["organization"])
                        save_user(
                            directory, undo, user, user.username, list(user.groups.order_by("id"))
                        )
        full_sync()
        row.refresh_from_db()
        if password:
            set_directory_password(dn, password)
            serializer.password_set = True
        return row


def check_container(row):
    if isinstance(row, Organization) and (row.groups.exists() or row.users.exists()):
        raise DirectoryConflict("Kuruluşun kullanıcılarını ve gruplarını önce taşıyın.")
    if isinstance(row, Group) and row.users.exists():
        raise DirectoryConflict("Grubun üyelerini önce taşıyın.")


def check_group_members(entry):
    placeholder = services.SEED_MEMBER_DN or f"cn=placeholder,{parent_dn(entry['dn'])}"
    if entry["memberUids"] or any(
        dn.casefold() != placeholder.casefold() for dn in entry["members"]
    ):
        raise DirectoryConflict("Grubun üyelerini önce taşıyın.")


def delete_policy_record(row):
    with editing():
        check_container(row)
        directory = Directory()
        entry = None
        if isinstance(row, User):
            entry = directory.account(row, row.username, retiring=True)
            remove = services.delete_user
        elif row.directory_source:
            entry = directory.container(row)
            if isinstance(row, Organization):
                remove = services.delete_organization
            else:
                check_group_members(entry)
                remove = services.delete_group
        row.delete()
        if entry:
            remove(entry["dn"])
