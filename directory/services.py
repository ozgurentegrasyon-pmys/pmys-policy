import base64
import hashlib
import os
from typing import Dict, Optional
from django.conf import settings
from ldap3 import BASE, SUBTREE as LDAP_SUBTREE, LEVEL as LDAP_LEVEL
from ldap3.core.exceptions import (
    LDAPAttributeError,
    LDAPCommunicationError,
    LDAPResponseTimeoutError,
)
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import escape_rdn, safe_dn, safe_rdn
from .ldap_client import LDAPUnavailable, ldap_conn
from .utils import ADD, DELETE, REPLACE

CFG = settings.LDAP_API
BASE_DN = CFG["BASE_DN"]
ORG_BASE_OU = CFG.get("ORG_BASE_OU") or ""
GROUP_SCHEMA = CFG["GROUP_SCHEMA"]
LOCK_METHOD = CFG["LOCK_METHOD"]
LDAP_PAGE_SIZE = 250
SEED_MEMBER_DN = CFG.get("BIND_DN")


def domain_base() -> str:
    return BASE_DN


def org_container_base() -> str:
    return f"{ORG_BASE_OU},{BASE_DN}" if ORG_BASE_OU else BASE_DN


def org_dn(org_name: str) -> str:
    return f"ou={escape_rdn(org_name)},{org_container_base()}"


def group_dn(group_cn: str, org_dn_str: str) -> str:
    return f"cn={escape_rdn(group_cn)},{org_dn_str}"


def user_dn(uid: str, group_dn_str: str) -> str:
    return f"uid={escape_rdn(uid)},{group_dn_str}"


def _opt_str(v: Optional[str]) -> Optional[str]:
    if v is None:
        return None
    s = str(v).strip()
    return s if s else None


def _attr(entry, key, default=None):
    try:
        v = entry[key].value
        return v if v is not None else default
    except Exception:
        return default


def _paged_entries(connection, *args, **query):
    entries = []
    seen_dns = set()
    cookie = None
    while True:
        connection.search(*args, **query, paged_size=LDAP_PAGE_SIZE, paged_cookie=cookie)
        result = connection.result
        if not result or result.get("result") != 0:
            raise LDAPUnavailable()
        for entry in connection.entries:
            dn = getattr(entry, "entry_dn", None)
            if dn is not None:
                key = dn.casefold()
                if key in seen_dns:
                    raise LDAPUnavailable(
                        "Dizin kaydı birden fazla kez döndü. Eşitleme durduruldu."
                    )
                seen_dns.add(key)
            entries.append(entry)
        controls = result.get("controls") or {}
        cookie = controls.get("1.2.840.113556.1.4.319", {}).get("value", {}).get("cookie")
        if not cookie:
            return entries


def load_tree(with_identity=False) -> Dict:
    with ldap_conn() as c:
        organizations = _paged_entries(
            c,
            search_base=org_container_base(),
            search_scope=LDAP_LEVEL,
            search_filter="(objectClass=organizationalUnit)",
            attributes=["ou", "description"] + (["entryUUID"] if with_identity else []),
        )
        orgs = []
        for o in organizations:
            o_dn = o.entry_dn
            o_name = _attr(o, "ou", "")
            o_desc = _attr(o, "description", "")
            if GROUP_SCHEMA == "both":
                group_filter = "(|(objectClass=groupOfNames)(objectClass=posixGroup))"
            elif GROUP_SCHEMA == "groupOfNames":
                group_filter = "(objectClass=groupOfNames)"
            else:
                group_filter = "(objectClass=posixGroup)"
            group_entries = _paged_entries(
                c,
                search_base=o_dn,
                search_scope=LDAP_LEVEL,
                search_filter=group_filter,
                attributes=["cn", "description", "member", "memberUid", "gidNumber", "objectClass"]
                + (["entryUUID"] if with_identity else []),
            )
            groups = []
            for g in group_entries:
                g_dn = g.entry_dn
                g_name = _attr(g, "cn", "")
                g_desc = _attr(g, "description", "")
                members = g.entry_attributes_as_dict.get("member", []) or []
                member_uids = g.entry_attributes_as_dict.get("memberUid", []) or []
                classes = {
                    value.casefold() for value in g.entry_attributes_as_dict.get("objectClass", [])
                }
                group_classes = [
                    name for name in ("groupOfNames", "posixGroup") if name.casefold() in classes
                ]
                groups.append(
                    {
                        "dn": g_dn,
                        **(
                            {"entryUUID": str(_attr(g, "entryUUID", "") or "")}
                            if with_identity
                            else {}
                        ),
                        "name": g_name,
                        "gidNumber": _attr(g, "gidNumber"),
                        "description": g_desc,
                        "members": members,
                        "memberUids": member_uids,
                        **({"groupClasses": group_classes} if group_classes else {}),
                    }
                )
            base_attrs = [
                "uid",
                "givenName",
                "sn",
                "mail",
                "telephoneNumber",
                "uidNumber",
                "gidNumber",
                "homeDirectory",
                "loginShell",
            ]
            if with_identity:
                base_attrs.append("entryUUID")
            lock_attr = "shadowExpire" if LOCK_METHOD == "shadow" else "pwdAccountLockedTime"

            def _search_users(attrs):
                return _paged_entries(
                    c,
                    search_base=o_dn,
                    search_scope=LDAP_SUBTREE,
                    search_filter="(&(objectClass=inetOrgPerson)(objectClass=posixAccount))",
                    attributes=attrs,
                )

            try:
                user_entries = _search_users(base_attrs + [lock_attr])
            except LDAPAttributeError:
                user_entries = _search_users(base_attrs)
            users = []
            for u in user_entries:
                users.append(
                    {
                        "dn": u.entry_dn,
                        "uid": _attr(u, "uid", ""),
                        **(
                            {"entryUUID": str(_attr(u, "entryUUID", "") or "")}
                            if with_identity
                            else {}
                        ),
                        "givenName": _attr(u, "givenName", ""),
                        "sn": _attr(u, "sn", ""),
                        "mail": _attr(u, "mail", ""),
                        "phone": _attr(u, "telephoneNumber", ""),
                        "uidNumber": _attr(u, "uidNumber"),
                        "gidNumber": _attr(u, "gidNumber"),
                        "homeDirectory": _attr(u, "homeDirectory", ""),
                        "loginShell": _attr(u, "loginShell", ""),
                        "isActive": not _is_locked(u),
                    }
                )
            orgs.append(
                {
                    "dn": o_dn,
                    **(
                        {"entryUUID": str(_attr(o, "entryUUID", "") or "")} if with_identity else {}
                    ),
                    "name": o_name,
                    "description": o_desc,
                    "groups": groups,
                    "users": users,
                }
            )
        memberships_by_dn, memberships_by_uid, group_names = {}, {}, {}
        for org in orgs:
            for group in org["groups"]:
                group_names[group["dn"]] = group["name"]
                for dn in group["members"]:
                    memberships_by_dn.setdefault(dn.casefold(), set()).add(group["dn"])
                for uid in group["memberUids"]:
                    memberships_by_uid.setdefault(uid, set()).add(group["dn"])
        for org in orgs:
            for user in org["users"]:
                user["groupDns"] = sorted(
                    memberships_by_dn.get(user["dn"].casefold(), set())
                    | memberships_by_uid.get(user["uid"], set())
                )
                user["groups"] = [group_names[dn] for dn in user["groupDns"]]
        return {"domain": BASE_DN, "organizations": orgs}


def _is_locked(user_entry) -> bool:
    try:
        locked = user_entry["pwdAccountLockedTime"].value
        if locked:
            return True
    except Exception:
        pass
    try:
        shadow = user_entry["shadowExpire"].value
        if shadow is not None and int(shadow) in (0, 1):
            return True
    except Exception:
        pass
    return False


def create_organization(name: str, description: str = "") -> str:
    dn = org_dn(name)
    with ldap_conn() as c:
        attrs = {"objectClass": ["top", "organizationalUnit"], "ou": name}
        if description:
            attrs["description"] = description
        if not c.add(dn, attributes=attrs):
            raise ValueError(c.result)
    return dn


def _renamed_dn(dn, old_dn, new_dn):
    parts = safe_dn(dn, decompose=True)
    suffix = safe_dn(old_dn, decompose=True)
    if len(parts) < len(suffix):
        return dn
    for actual, original in zip(parts[-len(suffix) :], suffix):
        if any(a.casefold() != b.casefold() for a, b in zip(actual, original)):
            return dn
    return (
        "".join(key + "=" + value + separator for key, value, separator in parts[: -len(suffix)])
        + new_dn
    )


def _rewrite_members(c, old_dn, new_dn):
    groups = _paged_entries(
        c, org_container_base(), "(objectClass=groupOfNames)", LDAP_SUBTREE, attributes=["member"]
    )
    for group in groups:
        members = group.entry_attributes_as_dict.get("member", [])
        replaced = {v: _renamed_dn(v, old_dn, new_dn) for v in members}
        removed = [v for v in members if replaced[v] != v]
        if not removed:
            continue
        added = [replaced[v] for v in removed if replaced[v] not in members]
        changes = [(DELETE, removed)]
        if added:
            changes.append((ADD, added))
        if not c.modify(group.entry_dn, {"member": changes}):
            raise ValueError(c.result)


def _update_container(dn, attribute, name, description, parent=None):
    with ldap_conn() as c:
        new_dn = dn
        old_rdn = safe_rdn(dn)[0]
        old_parent = dn[len(old_rdn) + 1 :]
        new_rdn = f"{attribute}={escape_rdn(name)}" if name else old_rdn
        target_parent = parent or old_parent
        if new_rdn != old_rdn or target_parent.casefold() != old_parent.casefold():
            new_dn = new_rdn + "," + target_parent
            if not c.modify_dn(
                dn, new_rdn, True, target_parent if target_parent != old_parent else None
            ):
                raise ValueError(c.result)
        try:
            if new_dn != dn:
                _rewrite_members(c, dn, new_dn)
            if description is not None:
                values = [description.strip()] if description.strip() else []
                if not c.modify(new_dn, {"description": [(REPLACE, values)]}):
                    raise ValueError(c.result)
        except (
            ValueError,
            LDAPUnavailable,
            LDAPCommunicationError,
            LDAPResponseTimeoutError,
            OSError,
        ):
            if new_dn != dn:
                with ldap_conn() as restore:
                    if not restore.modify_dn(
                        new_dn, old_rdn, True, old_parent if target_parent != old_parent else None
                    ):
                        raise LDAPUnavailable()
                    _rewrite_members(restore, new_dn, dn)
            raise
        return new_dn


def update_organization(dn: str, name: Optional[str] = None, description: Optional[str] = None):
    return _update_container(dn, "ou", name, description)


def delete_organization(dn: str):
    with ldap_conn() as c:
        if not c.delete(dn):
            raise ValueError(c.result)


def _next_number(attr_name: str) -> int:
    with ldap_conn() as c:
        if attr_name == "uidNumber":
            filt = "(&(objectClass=posixAccount)(uidNumber=*))"
            attrs = ["uidNumber"]
        elif attr_name == "gidNumber":
            filt = "(&(|(objectClass=posixAccount)(objectClass=posixGroup))(gidNumber=*))"
            attrs = ["gidNumber"]
        else:
            filt = f"({attr_name}=*)"
            attrs = [attr_name]
        entries = _paged_entries(
            c,
            search_base=domain_base(),
            search_scope=LDAP_SUBTREE,
            search_filter=filt,
            attributes=attrs,
        )
        mx = 10000
        for e in entries:
            try:
                val = getattr(e, attr_name, None)
                if val is None:
                    val = e.entry_attributes_as_dict.get(attr_name)
                if val is not None:
                    if hasattr(val, "value"):
                        val = val.value
                    if isinstance(val, list):
                        for v in val:
                            mx = max(mx, int(v))
                    else:
                        mx = max(mx, int(val))
            except Exception:
                pass
        return mx + 1


def create_group(org_dn: str, cn: str, description: Optional[str] = None):
    gdn = group_dn(cn, org_dn)
    desc = _opt_str(description)
    ocs = ["top"]
    attrs = {"cn": cn}
    if GROUP_SCHEMA in ("groupOfNames", "both"):
        ocs.append("groupOfNames")
        org_part = org_dn
        placeholder = SEED_MEMBER_DN or f"cn=placeholder,{org_part}"
        attrs["member"] = [placeholder]
    if GROUP_SCHEMA in ("posixGroup", "both"):
        ocs.append("posixGroup")
        gid = _next_number("gidNumber")
        attrs["gidNumber"] = str(gid)
    if desc is not None:
        attrs["description"] = desc
    attrs["objectClass"] = ocs
    with ldap_conn() as c:
        if not c.add(gdn, attributes=attrs):
            detail = str(c.result.get("message", "")).casefold()
            if (
                GROUP_SCHEMA == "both"
                and c.result.get("result") == 65
                and "structural" in detail
                and "groupofnames" in detail
                and "posixgroup" in detail
            ):
                from .write import DirectoryConflict

                raise DirectoryConflict(
                    "Dizin sunucusu groupOfNames ve posixGroup sınıflarını aynı grupta kabul etmiyor. "
                    "Sistem Ayarları’nda dizinin desteklediği grup şemasını seçin."
                )
            raise ValueError(c.result)
    return gdn


def update_group(
    dn: str, name: Optional[str] = None, description: Optional[str] = None, parent=None
):
    return _update_container(dn, "cn", name, description, parent)


def delete_group(dn: str):
    with ldap_conn() as c:
        if not c.delete(dn):
            raise ValueError(c.result)


def _group_state(group_dn_str):
    with ldap_conn() as c:
        ok = c.search(
            search_base=group_dn_str,
            search_scope=BASE,
            search_filter="(objectClass=*)",
            attributes=["objectClass", "member", "memberUid", "gidNumber"],
        )
        if not ok or not c.entries:
            raise ValueError(f"Group not found: {group_dn_str}")
        e = c.entries[0]
        try:
            ocs = set((oc.lower() for oc in e["objectClass"].values))
        except Exception:
            ocs = set()
        members = e.entry_attributes_as_dict.get("member", []) or []
        member_uids = e.entry_attributes_as_dict.get("memberUid", []) or []
        return (e, ocs, members, member_uids)


def add_membership(user_dn_str: str, group_dn_str: str, uid: Optional[str] = None):
    with ldap_conn() as c:
        _, classes, members, member_uids = _group_state(group_dn_str)
        changes = {}
        if "groupofnames" in classes and user_dn_str.casefold() not in {
            dn.casefold() for dn in members
        }:
            changes["member"] = [(ADD, [user_dn_str])]
            if SEED_MEMBER_DN in members:
                changes["member"].append((DELETE, [SEED_MEMBER_DN]))
        if "posixgroup" in classes and uid and uid not in member_uids:
            changes["memberUid"] = [(ADD, [uid])]
        if changes and not c.modify(group_dn_str, changes):
            raise ValueError(c.result)


def remove_membership(user_dn_str: str, group_dn_str: str, uid: Optional[str] = None):
    with ldap_conn() as c:
        e, ocs, members, member_uids = _group_state(group_dn_str)
        changes = {}
        matched_dn = next((dn for dn in members if dn.casefold() == user_dn_str.casefold()), None)
        if "groupofnames" in ocs and matched_dn:
            changes["member"] = [(DELETE, [matched_dn])]
            if len(members) == 1:
                placeholder = SEED_MEMBER_DN or domain_base()
                changes["member"].insert(0, (ADD, [placeholder]))
        if "posixgroup" in ocs and uid in member_uids:
            changes["memberUid"] = [(DELETE, [uid])]
        if changes and not c.modify(group_dn_str, changes):
            raise ValueError(c.result)
        return {
            attr: [(ADD if op == DELETE else DELETE, values) for op, values in reversed(operations)]
            for attr, operations in changes.items()
        }


def suggest_ids(org_dn_str: str, group_dn_str: Optional[str] = None) -> Dict[str, int]:
    uid_next = _next_number("uidNumber")
    gid_next: Optional[int] = None
    if group_dn_str:
        with ldap_conn() as c:
            c.search(
                search_base=group_dn_str,
                search_scope=BASE,
                search_filter="(objectClass=*)",
                attributes=["objectClass", "gidNumber"],
            )
            if c.entries:
                e = c.entries[0]
                try:
                    ocs = set((oc.lower() for oc in e["objectClass"].values))
                except Exception:
                    ocs = set()
                if "posixgroup" in ocs:
                    try:
                        g = e["gidNumber"].value
                        if g is not None:
                            gid_next = int(g)
                    except Exception:
                        pass
    if gid_next is None:
        gid_next = _next_number("gidNumber")
    return {"uidNumber": int(uid_next), "gidNumber": int(gid_next)}


def _hash_ssha(password: str) -> str:
    salt = os.urandom(4)
    sha = hashlib.sha1(password.encode("utf-8"))
    sha.update(salt)
    digest = sha.digest() + salt
    return "{SSHA}" + base64.b64encode(digest).decode("utf-8")


def create_user(org_dn_str: str, data: Dict, primary_group_dn: Optional[str]) -> str:
    uid = data["uid"]
    dn = user_dn(uid, primary_group_dn or org_dn_str)
    values = dict(data)
    if not values.get("gidNumber") and primary_group_dn:
        values["gidNumber"] = suggest_ids(org_dn_str, primary_group_dn)["gidNumber"]
    create_user_at_dn(dn, values, org_dn_str)
    try:
        if primary_group_dn:
            add_membership(dn, primary_group_dn, uid)
        if data.get("isActive") is False:
            set_user_active(dn, False)
    except Exception:
        delete_user(dn)
        raise
    return dn


def _check_uid_number(number, dn=None):
    try:
        value = int(number)
    except (ValueError, TypeError):
        raise ValueError("Geçerli bir POSIX kullanıcı numarası girin.") from None
    with ldap_conn() as c:
        c.search(
            domain_base(),
            f"(&(objectClass=posixAccount)(uidNumber={value}))",
            LDAP_SUBTREE,
            attributes=["uid"],
        )
        if c.result["result"] != 0:
            raise LDAPUnavailable()
        if any(not dn or e.entry_dn.casefold() != dn.casefold() for e in c.entries):
            from .write import DirectoryConflict

            raise DirectoryConflict("Bu POSIX kullanıcı numarası başka bir hesaba ait.")


def create_user_at_dn(dn: str, data: Dict, org_dn_str: Optional[str] = None) -> str:
    if "uid=" not in dn:
        raise ValueError("dn, 'uid=' ile başlamalı")
    uid = data.get("uid") or dn.split(",", 1)[0].split("=", 1)[1]
    given = data.get("givenName", "")
    sn = data.get("sn", "")
    cn = (given + " " + sn).strip() or uid
    uidNumber = data.get("uidNumber") or _next_number("uidNumber")
    _check_uid_number(uidNumber)
    gidNumber = data.get("gidNumber") or _next_number("gidNumber")
    home = data.get("homeDirectory") or f"/home/{uid}"
    shell = data.get("loginShell") or "/bin/bash"
    attrs = {
        "objectClass": ["top", "inetOrgPerson", "posixAccount", "shadowAccount"],
        "uid": uid,
        "cn": cn,
        "sn": sn or uid,
        "uidNumber": str(uidNumber),
        "gidNumber": str(gidNumber),
        "homeDirectory": home,
        "loginShell": shell,
    }
    if given:
        attrs["givenName"] = given
    mail = data.get("mail")
    phone = data.get("phone")
    if mail:
        attrs["mail"] = mail
    if phone:
        attrs["telephoneNumber"] = phone
    userPassword = data.get("userPassword")
    if userPassword:
        attrs["userPassword"] = _hash_ssha(userPassword)
    with ldap_conn() as c:
        if not c.add(dn, attributes=attrs):
            raise ValueError(c.result)
    return dn


def update_user(dn: str, data: Dict):
    changes = {}

    def put(attr, val):
        if val is None:
            return
        if isinstance(val, str) and val.strip() == "":
            changes[attr] = [(REPLACE, [])]
        else:
            changes[attr] = [(REPLACE, [val])]

    put("givenName", data.get("givenName"))
    put("sn", data.get("sn"))
    cn_val = f"{data.get('givenName', '')} {data.get('sn', '')}".strip()
    if cn_val:
        put("cn", cn_val)
    put("mail", data.get("mail"))
    put("telephoneNumber", data.get("phone"))
    user_password = data.get("userPassword")
    if user_password:
        changes["userPassword"] = [(REPLACE, [_hash_ssha(user_password)])]
    if data.get("uidNumber") is not None:
        _check_uid_number(data["uidNumber"], dn)
        put("uidNumber", str(data["uidNumber"]))
    if data.get("gidNumber") is not None:
        put("gidNumber", str(data["gidNumber"]))
    put("homeDirectory", data.get("homeDirectory"))
    put("loginShell", data.get("loginShell"))
    if changes:
        with ldap_conn() as c:
            if not c.modify(dn, changes):
                raise ValueError(c.result)


def delete_user(dn: str):
    with ldap_conn() as c:
        c.search(dn, "(objectClass=posixAccount)", BASE, attributes=["uid"])
        if not c.entries or c.result["result"] != 0:
            raise ValueError("Dizin kullanıcısı okunamadı")
        uid = _attr(c.entries[0], "uid")
        lookup = f"(|(member={escape_filter_chars(dn)})(memberUid={escape_filter_chars(uid)}))"
        entries = _paged_entries(c, org_container_base(), lookup, LDAP_SUBTREE, attributes=["cn"])
        groups = [entry.entry_dn for entry in entries]
        removed = {}
        try:
            for group in groups:
                removed[group] = remove_membership(dn, group, uid)
            if not c.delete(dn):
                raise ValueError(c.result)
        except (
            ValueError,
            LDAPUnavailable,
            LDAPCommunicationError,
            LDAPResponseTimeoutError,
            OSError,
        ) as error:
            with ldap_conn() as retry:
                if not isinstance(error, ValueError):
                    retry.search(dn, "(objectClass=posixAccount)", BASE, attributes=["uid"])
                    if (
                        retry.result["result"] != 0
                        or not retry.entries
                        or _attr(retry.entries[0], "uid") != uid
                    ):
                        raise LDAPUnavailable()
                for group, restore in reversed(removed.items()):
                    if restore and not retry.modify(group, restore):
                        raise LDAPUnavailable()
            raise
    return uid


def move_user(user_dn_str: str, to_group_dn: str):
    from .write import Directory, editing, parent_dn

    with editing() as undo:
        directory = Directory()
        entry = directory.require(user_dn_str, "user")
        group = directory.require(to_group_dn, "group")["dn"]
        memberships = directory.membership(entry) - {parent_dn(entry["dn"])}
        memberships.add(group)
        return directory.edited_user(
            undo, entry, entry["uid"], parent_dn(group), memberships, {}, preferred_parent=group
        )


def set_user_active(dn: str, active: bool, method: Optional[str] = None):
    method = method or LOCK_METHOD
    with ldap_conn() as c:
        attribute, locked = (
            ("pwdAccountLockedTime", "000001010000Z")
            if method == "ppolicy"
            else ("shadowExpire", "1")
        )
        if not c.modify(dn, {attribute: [(REPLACE, [] if active else [locked])]}):
            raise ValueError(c.result)
