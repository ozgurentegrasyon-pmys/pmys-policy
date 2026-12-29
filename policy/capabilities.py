import json
from pathlib import Path

from rest_framework.exceptions import ValidationError

SUPPORTED = frozenset(
    json.loads(Path(__file__).with_name("supported.json").read_text(encoding="utf-8"))
)


def ensure_new_assignments(policies, existing_ids=()):
    existing = set(existing_ids)
    rejected = [
        p.name for p in policies if p.pk not in existing and p.policy_type.name not in SUPPORTED
    ]
    if rejected:
        raise ValidationError(
            "Bu politikalar ajan tarafından desteklenmiyor: " + ", ".join(rejected)
        )
    return policies


class PolicySelectionMixin:
    def validate(self, attrs):
        attrs = super().validate(attrs)
        if "policies" in attrs:
            existing = self.instance.policies.values_list("pk", flat=True) if self.instance else ()
            try:
                ensure_new_assignments(attrs["policies"], existing)
            except ValidationError as error:
                field = "policy_ids" if "policy_ids" in self.fields else "policies"
                raise ValidationError({field: error.detail}) from error
        return attrs
