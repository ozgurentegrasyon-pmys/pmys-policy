from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings

from policy.models import Policy, PolicyAssignment, PolicyType
from user.models import Group, Organization, User


class TargetReviewTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        get_user_model().objects.create_user("pmys-gateway")
        cls.kind = PolicyType.objects.create(name="apply_auto_lock_screen")
        cls.rule = Policy.objects.create(
            name="Ekran", policy_type=cls.kind, parameters={"minute": "8"}
        )
        cls.org = Organization.objects.create(name="Merkez")
        cls.team = Group.objects.create(name="Destek", organization=cls.org)
        cls.person = User.objects.create(username="deniz", organization=cls.org)
        cls.peer = User.objects.create(username="kaan")
        cls.team.users.add(cls.person)

    def setUp(self):
        self.client.defaults.update(
            HTTP_X_PMYS_INTERNAL=settings.PMYS_INTERNAL_TOKEN, HTTP_X_PMYS_USER="operator"
        )

    def review(self, **targets):
        records = self.client.get("/policy/targets/").json()
        return {
            "add": [self.rule.pk],
            "targets": {scope: [obj.pk] for scope, obj in targets.items()},
            "expected_targets": {
                scope: {
                    str(row["id"]): row["revision"] for row in records[scope] if row["id"] == obj.pk
                }
                for scope, obj in targets.items()
            },
        }

    def confirm(self, data, status):
        response = self.client.patch("/policy/targets/", data, content_type="application/json")
        self.assertEqual(response.status_code, status, response.content)

    def test_member_replacement_aborts_group_and_user_assignment_together(self):
        draft = self.review(groups=self.team, users=self.person)
        self.team.users.set([self.peer])
        self.confirm(draft, 409)
        self.assertFalse(PolicyAssignment.objects.exists())
        self.assertFalse(self.person.policies.exists())
        self.assertFalse(self.team.policies.exists())
        self.confirm(self.review(groups=self.team, users=self.person), 200)

    def test_organization_review_accounts_for_direct_and_group_membership(self):
        draft = self.review(organizations=self.org)
        self.team.users.add(self.peer)
        self.confirm(draft, 409)
        self.assertFalse(self.org.policies.exists())
        other = Group.objects.create(name="Diğer ekip", organization=self.org)
        updated = self.review(organizations=self.org)
        other.users.add(self.peer)
        self.confirm(updated, 200)

    def test_organization_member_replacement_without_a_change_in_total(self):
        draft = self.review(organizations=self.org)
        self.person.organization = Organization.objects.create(name="Şube")
        self.person.save()
        self.peer.organization = self.org
        self.peer.save()
        self.confirm(draft, 409)
        self.assertFalse(self.org.policies.exists())

    def test_group_member_disable_requires_review(self):
        draft = self.review(groups=self.team)
        self.person.is_active = False
        self.person.save()
        self.confirm(draft, 409)

    def test_change_unrelated_to_reviewed_organization_does_not_cancel_it(self):
        draft = self.review(organizations=self.org)
        self.peer.organization = Organization.objects.create(name="Şube")
        self.peer.save()
        self.team.users.add(self.peer)
        self.confirm(draft, 200)

    def test_template_type_change_invalidates_pending_reviews(self):
        from policy.parameters import revision

        draft = self.review(users=self.person)
        draft["expected_revisions"] = {str(self.rule.pk): revision(self.rule)}
        self.kind.name = "apply_screensaver_timeout"
        self.kind.save()
        self.confirm(draft, 409)

    @override_settings(AUTH_LDAP_SERVER_URI="", AUTH_LDAP_BIND_DN="")
    def test_existing_local_container_names_return_validation_error(self):
        self.client.raise_request_exception = False
        for scope, name in (("organizations", self.org.name), ("groups", self.team.name)):
            with self.subTest(scope=scope):
                response = self.client.post(
                    f"/user/{scope}/", {"name": name}, content_type="application/json"
                )
                self.assertEqual(response.status_code, 400)

    def test_moved_user_must_be_reviewed_even_if_direct_organization_has_not_changed(self):
        draft = self.review(users=self.person)
        other = Group.objects.create(name="Şube", organization=self.org)
        self.person.groups.set([other])
        self.confirm(draft, 409)
        self.assertFalse(self.person.policies.exists())
        self.confirm(self.review(users=self.person), 200)

    def test_new_inherited_policy_requires_review_before_user_override_is_removed(self):
        self.person.policies.add(self.rule)
        draft = self.review(users=self.person)
        draft["remove"] = draft.pop("add")
        self.team.policies.add(self.rule)
        self.confirm(draft, 409)
        self.assertTrue(self.person.policies.filter(pk=self.rule.pk).exists())
        current = self.review(users=self.person)
        current["remove"] = current.pop("add")
        self.confirm(current, 200)
        self.assertFalse(self.person.policies.exists())
        self.assertTrue(self.team.policies.filter(pk=self.rule.pk).exists())
