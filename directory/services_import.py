import hashlib
import json
from collections import defaultdict

from user.models import User
from . import services as svc
from .files import dn_parts, invalid, organization_name
from .write import checked_uid, parent_dn


def _group_dn(reference, org_dn):
    if reference.casefold().startswith("cn=") and "," in reference:
        attribute, name = dn_parts(reference)[0]
        if attribute != "cn":
            invalid("Grup bilgisi geçersiz.")
        org_dn = svc.org_dn(organization_name(reference))
        return svc.group_dn(name, org_dn)
    return svc.group_dn(reference, org_dn)


def _snapshot(directory):
    entries = []
    for row in directory.by_dn.values():
        fields = {
            k: sorted(v) if isinstance(v, list) else v
            for k, v in row.items()
            if k not in ("users", "groups")
        }
        entries.append(fields)
    entries.sort(key=lambda row: row["dn"])
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def compute_plan(payload, directory, options):
    changes, blockers = [], []
    groups = {row["dn"].casefold(): row["dn"] for row in directory.groups.values()}
    seen = set()
    links = defaultdict(set)
    local_names = {name.casefold() for name in User.objects.values_list("username", flat=True)}
    numbers = {
        str(user["uidNumber"]): uid
        for uid, user in directory.users.items()
        if user.get("uidNumber")
    }

    def add(kind, action, dn, **fields):
        changes.append({"kind": kind, "action": action, "dn": dn, **fields})

    def reject(kind, identifier, reason):
        blockers.append({"kind": kind, "reason": f"{identifier} — {reason}"})

    def container(kind, dn, name, item):
        if dn.casefold() in seen:
            reject(kind, name, "Dosyada birden fazla kayıt var.")
        seen.add(dn.casefold())
        existing = directory.by_dn.get(dn.casefold())
        if not existing:
            add(kind, "create", dn, name=name, description=item.get("description", ""))
        elif "description" in item and item["description"] != existing.get("description", ""):
            add(kind, "update", existing["dn"], description=item["description"])

    for org in payload["organizations"]:
        org_dn = svc.org_dn(org["name"])
        container("organization", org_dn, org["name"], org)
        for group in org.get("groups", []):
            dn = svc.group_dn(group["cn"], org_dn)
            container("group", dn, group["cn"], group)
            groups.setdefault(dn.casefold(), dn)
            for member in group.get("members", []):
                key, value = dn_parts(member)[0]
                if key == "uid":
                    links[value.casefold()].add(dn)
            for uid in group.get("memberUids", []):
                links[uid.casefold()].add(dn)

    account_names = set()
    for org in payload["organizations"]:
        org_dn = svc.org_dn(org["name"])
        for user in org.get("users", []):
            uid = checked_uid(user["uid"])
            key = uid.casefold()
            existing = directory.users.get(key)
            if key in account_names:
                reject("user", uid, "Kullanıcı dosyada birden fazla kez tanımlanmış.")
            account_names.add(key)
            if not existing and key in local_names:
                reject("user", uid, "Bu ad başka bir Politika hesabına ait.")
            if (
                existing
                and directory.organization_of(existing)["dn"].casefold() != org_dn.casefold()
            ):
                reject("user", uid, "Kullanıcı başka bir kuruluşta kayıtlı.")
            number = user.get("uidNumber")
            if number is not None:
                owner = numbers.setdefault(str(number), key)
                if owner != key:
                    reject("user", uid, "Kullanıcı numarası başka bir hesaba ait.")
            current = directory.membership(existing) if existing else set()
            raw = user.get("groupDns", user.get("groups"))
            desired = set(current) if raw is None else {_group_dn(group, org_dn) for group in raw}
            desired.update(links.pop(key, set()))
            primary = user.get("primaryGroup")
            if primary:
                primary = _group_dn(primary, org_dn)
                if parent_dn(primary).casefold() != org_dn.casefold():
                    reject("user", uid, "Birincil grup aynı kuruluşta olmalıdır.")
                desired.add(primary)
            elif user.get("dn"):
                parts = dn_parts(user["dn"])
                if len(parts) > 1 and parts[1][0] == "cn":
                    primary = svc.group_dn(parts[1][1], org_dn)
                    desired.add(primary)
            elif not existing and raw:
                primary = next(
                    (dn for dn in sorted(desired) if parent_dn(dn).casefold() == org_dn.casefold()),
                    None,
                )
            for dn in sorted(desired):
                if dn.casefold() not in groups:
                    if (
                        options.get("autoCreateMissingGroups")
                        and parent_dn(dn).casefold() == org_dn.casefold()
                    ):
                        name = dn_parts(dn)[0][1]
                        add("group", "create", dn, name=name, description="")
                        groups[dn.casefold()] = dn
                    else:
                        reject("group", uid, f"Grup bulunamadı: {dn}")
            desired = {groups.get(dn.casefold(), dn) for dn in desired}
            fields = {
                name: user[name]
                for name in (
                    "givenName",
                    "sn",
                    "mail",
                    "phone",
                    "uidNumber",
                    "gidNumber",
                    "homeDirectory",
                    "loginShell",
                    "isActive",
                )
                if user.get(name) is not None
            }
            if not existing:
                if user.get("userPassword"):
                    fields["userPassword"] = user["userPassword"]
                add(
                    "user",
                    "create",
                    svc.user_dn(uid, primary or org_dn),
                    uid=uid,
                    org=org_dn,
                    primary=primary,
                    groups=sorted(desired),
                    fields=fields,
                )
                continue
            fields = {
                name: value
                for name, value in fields.items()
                if str(existing.get(name)) != str(value)
            }
            old_parent = parent_dn(existing["dn"])
            target = primary or (
                old_parent if old_parent in desired or old_parent == org_dn else org_dn
            )
            if fields or current != desired or target != old_parent:
                add(
                    "user",
                    "move" if target != old_parent else "update",
                    existing["dn"],
                    uid=uid,
                    org=org_dn,
                    primary=target,
                    groups=sorted(desired),
                    added=sorted(desired - current),
                    removed=sorted(current - desired),
                    fields=fields,
                )

    for key, memberships in links.items():
        existing = directory.users.get(key)
        if not existing:
            reject("user", key, "Grup üyesi dizinde veya dosyada bulunamadı.")
            continue
        for group in sorted(memberships - directory.membership(existing)):
            add("user", "membership_add", existing["dn"], uid=existing["uid"], targetDn=group)
    return {"changes": changes, "blockers": blockers, "revision": _snapshot(directory)}


def apply_plan(plan, directory, undo):
    if plan["revision"] != _snapshot(directory):
        invalid("Dizin değişti. Dosyayı yeniden doğrulayın.")
    results = []
    for change in plan["changes"]:
        kind, action, dn = change["kind"], change["action"], change["dn"]
        if kind in ("group", "organization"):
            if action == "create":
                if kind == "group":
                    new = svc.create_group(parent_dn(dn), change["name"], change["description"])
                    undo.callback(svc.delete_group, new)
                else:
                    new = svc.create_organization(change["name"], change["description"])
                    undo.callback(svc.delete_organization, new)
            else:
                update = svc.update_organization if kind == "organization" else svc.update_group
                previous = directory.require(dn, kind)["description"]
                update(dn, description=change["description"])
                undo.callback(update, dn, description=previous)
        elif action == "membership_add":
            svc.add_membership(dn, change["targetDn"], change["uid"])
            undo.callback(svc.remove_membership, dn, change["targetDn"], change["uid"])
        elif action == "create":
            uid = change["uid"]
            if User.objects.filter(username__iexact=uid).exists():
                invalid(
                    "Kullanıcı adı Politika dizininde kullanılıyor. Dosyayı yeniden doğrulayın."
                )
            created = svc.create_user(
                change["org"], dict(change["fields"], uid=uid), change["primary"]
            )
            undo.callback(svc.delete_user, created)
            for group in change["groups"]:
                if group != change["primary"]:
                    svc.add_membership(created, group, uid)
        else:
            directory.edited_user(
                undo,
                directory.require(dn, "user"),
                change["uid"],
                change["org"],
                change["groups"],
                change["fields"],
                preferred_parent=change["primary"],
            )
        results.append({"kind": kind, "action": action, "dn": dn, "ok": True})
    return results


def preview(plan):
    stats = defaultdict(int)
    rows = []
    for change in plan["changes"]:
        kind, action = change["kind"], change["action"]
        category = "org" if kind == "organization" else kind
        if action == "membership_add":
            stats["mshipAdd"] += 1
        else:
            stats[category + action.capitalize()] += 1
        stats["mshipAdd"] += len(
            change.get("added", change.get("groups", []) if action == "create" else [])
        )
        stats["mshipRemove"] += len(change.get("removed", []))
        row = {
            key: change[key]
            for key in ("kind", "action", "dn", "targetDn", "primary", "added", "removed", "groups")
            if key in change
        }
        row["fields"] = [key for key in change.get("fields", {}) if key != "userPassword"]
        rows.append(row)
    return {
        "changes": rows,
        "stats": dict(stats),
        "warnings": [],
        "blockers": plan["blockers"],
        "canApply": not plan["blockers"] and bool(rows),
    }
