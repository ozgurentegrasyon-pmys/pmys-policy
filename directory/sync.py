import hashlib
from collections import defaultdict

from django.conf import settings
from django.db import connection, transaction

from user.models import Group, Organization, User
from .ldap_client import LDAPUnavailable
from .models import DirectoryUserOrigin
from .services import load_tree, org_container_base


def source_key():
    base = f"{settings.AUTH_LDAP_SERVER_URI}|{org_container_base()}"
    return hashlib.sha256(base.encode()).hexdigest()


def _entry_key(entry):
    key = entry.get("entryUUID")
    if not key:
        raise LDAPUnavailable("Dizin kaydının kalıcı kimliği okunamadığı için eşitleme durduruldu.")
    return key


def validate_identities(organizations):
    seen = set()
    for org in organizations:
        for entry in (org, *org["groups"], *org["users"]):
            if "uid" in entry and "entryUUID" not in entry:
                continue
            key = _entry_key(entry).casefold()
            if key in seen:
                raise LDAPUnavailable(
                    "Aynı dizin kimliği birden fazla kayıtta bulunduğu için eşitleme durduruldu."
                )
            seen.add(key)


def _mirror(model, entry, source, counts, **extra):
    fields = {"name": entry["name"], "description": entry.get("description") or "", **extra}
    row, created = model.objects.get_or_create(
        directory_source=source,
        directory_key=_entry_key(entry),
        defaults=fields,
    )
    if created:
        counts[0] += 1
    else:
        changed = [key for key, value in fields.items() if getattr(row, key) != value]
        if changed:
            for key in changed:
                setattr(row, key, fields[key])
            row.save(update_fields=changed)
            counts[1] += 1
    return row


def _users(organizations, groups, source, organization_ids):
    created = updated = linked = 0
    existing = defaultdict(list)
    for row in User.objects.all():
        existing[row.username.casefold()].append(row)
    owned = set(DirectoryUserOrigin.objects.filter(source=source).values_list("user_id", flat=True))
    origins = {row.user_id: row for row in DirectoryUserOrigin.objects.filter(source=source)}
    by_identity = {
        row.entry_uuid: row.user
        for row in DirectoryUserOrigin.objects.filter(source=source)
        .exclude(entry_uuid="")
        .select_related("user")
    }
    seen = set()
    by_dn = {}
    by_uid = {}
    usernames = set()
    for org in organizations:
        for entry in org["users"]:
            uid = entry["uid"]
            if not uid:
                continue
            if uid.casefold() in usernames:
                raise LDAPUnavailable(
                    "Bir kullanıcı adı birden fazla dizin kaydında bulunduğu için eşitleme durduruldu."
                )
            usernames.add(uid.casefold())
            values = {
                "organization_id": organization_ids[_entry_key(org)],
                "email": entry.get("mail") or "",
                "first_name": entry.get("givenName") or "",
                "last_name": entry.get("sn") or "",
                "is_active": entry.get("isActive", True),
            }
            identity = entry.get("entryUUID") or ""
            user = by_identity.get(identity) if identity else None
            matches = existing.get(uid.casefold(), [])
            if len(matches) > 1:
                raise LDAPUnavailable("Kullanıcı adı birden fazla Politika kaydıyla eşleşiyor.")
            named = matches[0] if matches else None
            if user and named and user.pk != named.pk:
                raise LDAPUnavailable("Dizin kullanıcı adı başka bir Politika kaydına ait.")
            user = user or named
            if user is None:
                user = User.objects.create(username=uid, **values)
                DirectoryUserOrigin.objects.create(user=user, source=source, entry_uuid=identity)
                existing[uid.casefold()].append(user)
                owned.add(user.pk)
                created += 1
            elif user.pk not in owned:
                continue
            else:
                origin = origins[user.pk]
                if origin.entry_uuid and not identity:
                    raise LDAPUnavailable("Dizin kullanıcısının kalıcı kimliği okunamadı.")
                if origin.entry_uuid and origin.entry_uuid != identity:
                    continue
                if identity and not origin.entry_uuid:
                    origin.entry_uuid = identity
                    origin.save(update_fields=["entry_uuid"])
                values["username"] = uid
                changed = [key for key, value in values.items() if getattr(user, key) != value]
                if changed:
                    for key in changed:
                        setattr(user, key, values[key])
                    user.save(update_fields=changed)
                    updated += 1
            seen.add(user.pk)
            by_dn[entry["dn"].casefold()] = user.pk
            by_uid[uid] = user.pk
    retired = User.objects.filter(pk__in=owned - seen).select_related("organization")
    for account in retired:
        changed = []
        if account.is_active:
            account.is_active = False
            changed.append("is_active")
        if account.organization_id and account.organization.directory_source == source:
            account.organization = None
            changed.append("organization")
        if changed:
            account.save(update_fields=changed)
            updated += 1
    for entry, group in groups:
        expected = {
            by_dn[dn.casefold()] for dn in entry.get("members", []) if dn.casefold() in by_dn
        }
        expected.update(by_uid[uid] for uid in entry.get("memberUids", []) if uid in by_uid)
        current = set(group.users.values_list("pk", flat=True))
        removed = (current & owned) - expected
        added = expected - current
        if removed:
            group.users.remove(*removed)
        if added:
            group.users.add(*added)
            linked += len(added)
    return created, updated, linked


def lock_source(source):
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [int(source[:15], 16)])


@transaction.atomic
def _synchronize(level, organizations=None):
    source = source_key()
    lock_source(source)
    if organizations is None:
        organizations = load_tree(with_identity=True)["organizations"]
    validate_identities(organizations)
    organization_ids = {}
    org_counts, group_counts = [0, 0], [0, 0]
    present = set()
    groups = []
    for entry in organizations:
        org = _mirror(Organization, entry, source, org_counts)
        present.add(org.pk)
        organization_ids[_entry_key(entry)] = org.pk
        if level != "orgs":
            for item in entry["groups"]:
                group = _mirror(Group, item, source, group_counts, organization_id=org.pk)
                groups.append((item, group))
    if level != "orgs":
        Group.objects.filter(directory_source=source).exclude(
            pk__in=[g.pk for _, g in groups]
        ).delete()
    stale = Organization.objects.filter(directory_source=source).exclude(pk__in=present)
    if level == "orgs":
        moving = Group.objects.filter(organization__in=stale, directory_source=source)
        if moving.exists():
            destinations = {
                _entry_key(group): organization_ids[_entry_key(org)]
                for org in organizations
                for group in org["groups"]
            }
            for row in moving:
                if row.directory_key in destinations:
                    row.organization_id = destinations[row.directory_key]
                    row.save(update_fields=["organization"])
    for group in Group.objects.filter(organization__in=stale).exclude(directory_source=source):
        group.organization = None
        group.save(update_fields=["organization"])
    stale.delete()
    result = {"orgs": tuple(org_counts), "groups": tuple(group_counts)}
    if level == "users":
        result["users"] = _users(organizations, groups, source, organization_ids)
    return result


def sync_organizations():
    return _synchronize("orgs")["orgs"]


def sync_groups():
    return _synchronize("groups")["groups"]


def sync_users():
    return _synchronize("users")["users"]


def full_sync(*, organizations=None):
    return _synchronize("users", organizations)
