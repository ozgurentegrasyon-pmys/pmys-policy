import json
from io import BytesIO

from ldap.dn import str2dn
from ldap import LDAPError
from ldif import LDIFRecordList
from rest_framework.exceptions import ValidationError


def invalid(message):
    raise ValidationError({"error": message})


def dn_parts(dn):
    try:
        parts = str2dn(dn)
        if not parts or any(len(row) != 1 for row in parts):
            raise ValueError
        return [(row[0][0].lower(), row[0][1]) for row in parts]
    except (LDAPError, TypeError, ValueError, UnicodeError):
        invalid("Dizin kaydının ayırt edici adı geçersiz.")


def organization_name(dn):
    if isinstance(dn, dict):
        dn = dn.get("dn")
    for kind, value in dn_parts(dn):
        if kind == "ou":
            return value
    invalid("Kayıt için kuruluş bilgisi bulunamadı.")


def normalize_payload(data):
    if not isinstance(data, dict):
        invalid("Dosyada bir LDAP dizini veya dizin kaydı bulunmalıdır.")
    if "organizations" in data:
        return data
    if "organization" in data and ("group" in data or "user" in data):
        name = organization_name(data["organization"])
        key = "group" if "group" in data else "user"
        return {"organizations": [{"name": name, key + "s": [data[key]]}]}
    if "name" in data and ("groups" in data or "users" in data):
        return {"organizations": [data]}
    invalid("Kuruluşlar, gruplar veya kullanıcılar bulunamadı.")


def ldif_payload(raw):
    if any(
        b":<" in line.split(b" ", 1)[0] or line.lower().startswith(b"changetype:")
        for line in raw.splitlines()
    ):
        invalid("Yalnızca kayıt içeren LDIF dosyaları desteklenir.")
    reader = LDIFRecordList(BytesIO(raw), process_url_schemes=[])
    try:
        reader.parse()
    except (ValueError, TypeError, IndexError, UnicodeError, LDAPError):
        invalid("LDIF dosyası okunamadı.")
    organizations = {}
    for dn, attrs in reader.all_records:
        if not dn:
            invalid("LDIF kaydı için DN gerekli.")
        fields = {k.lower(): [s.decode("utf-8") for s in values] for k, values in attrs.items()}
        parts = dn_parts(dn)
        key, value = parts[0]
        org_name = organization_name(dn)
        org = organizations.setdefault(org_name, {"name": org_name, "groups": [], "users": []})
        if key == "ou":
            if "description" in fields:
                org["description"] = fields["description"][0]
        elif key == "cn":
            group = {
                "cn": value,
                "dn": dn,
                "members": fields.get("member", []),
                "memberUids": fields.get("memberuid", []),
            }
            if "description" in fields:
                group["description"] = fields["description"][0]
            org["groups"].append(group)
        elif key == "uid":
            user = {"uid": value, "dn": dn}
            for attribute in (
                "givenName",
                "sn",
                "mail",
                "uidNumber",
                "gidNumber",
                "homeDirectory",
                "loginShell",
            ):
                if attribute.lower() in fields:
                    user[attribute] = fields[attribute.lower()][0]
            if "telephonenumber" in fields:
                user["phone"] = fields["telephonenumber"][0]
            if "shadowexpire" in fields:
                user["isActive"] = fields["shadowexpire"][0] not in ("0", "1")
            if "pwdaccountlockedtime" in fields:
                user["isActive"] = False
            if len(parts) > 1 and parts[1][0] == "cn":
                user["primaryGroup"] = parts[1][1]
            org["users"].append(user)
        else:
            invalid("LDIF dosyasında desteklenmeyen bir kayıt var.")
    return {"organizations": list(organizations.values())}


def read_file(upload):
    raw = upload.read()
    try:
        text = raw.decode("utf-8-sig")
        if not text.strip():
            invalid("Dosya boş.")
        if upload.name.lower().endswith(".ldif"):
            return ldif_payload(text.encode("utf-8"))
        return normalize_payload(json.loads(text))
    except (ValueError, UnicodeError, RecursionError, IndexError, TypeError):
        invalid("Dosya okunamadı. UTF-8 kodlamalı bir JSON veya LDIF dosyası seçin.")
