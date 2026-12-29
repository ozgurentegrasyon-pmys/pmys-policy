import hashlib
import json

from rest_framework.exceptions import APIException


class RecordChanged(APIException):
    status_code = 409
    default_detail = "Kayıt değişti. Listeyi yenileyip güncel bilgileri kontrol edin."


def revision(values):
    content = json.dumps(values, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(content.encode()).hexdigest()


def verify_revision(data, current):
    if "expected_revision" in data and data["expected_revision"] != current:
        raise RecordChanged()


def entry_revision(entry):
    values = {
        key: sorted(value) if isinstance(value, list) else value
        for key, value in entry.items()
        if key not in ("users", "groups", "revision")
    }
    return revision(values)


def for_display(entry):
    data = dict(entry)
    if data.pop("entryUUID", None):
        data["revision"] = entry_revision(entry)
    return data
