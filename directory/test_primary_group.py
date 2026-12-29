from contextlib import ExitStack
from unittest.mock import patch

from django.test import SimpleTestCase

from directory import services
from directory.write import Directory


class PrimaryGroupTests(SimpleTestCase):
    def setUp(self):
        self.org = services.org_dn("Şirket")
        self.first = services.group_dn("Birim A", self.org)
        self.second = services.group_dn("Birim B", self.org)
        self.person = {
            "uid": "ada",
            "dn": services.user_dn("ada", self.first),
            "isActive": True,
            "gidNumber": 10201,
            "entryUUID": "user",
        }
        groups = [
            {
                "dn": dn,
                "entryUUID": str(i),
                "members": [],
                "memberUids": ["ada"],
                "gidNumber": str(i),
            }
            for i, dn in enumerate((self.first, self.second), 10201)
        ]
        snapshot = {
            "organizations": [
                {"entryUUID": "org", "dn": self.org, "groups": groups, "users": [self.person]}
            ]
        }
        self.enterContext(patch("directory.services.load_tree", return_value=snapshot))
        self.enterContext(patch("directory.services.add_membership"))
        self.enterContext(patch("directory.services.remove_membership"))
        self.enterContext(patch("directory.write.rename"))
        self.update = self.enterContext(patch("directory.services.update_user"))
        self.directory = Directory()

    def move(self, groups, values=None, rollback=False):
        with ExitStack() as undo:
            dn = self.directory.edited_user(
                undo, self.person, "ada", self.org, groups, values or {}
            )
            if not rollback:
                undo.pop_all()
            return dn

    def test_move_changes_the_primary_group_even_if_the_form_sent_the_old_number(self):
        dn = self.move([self.second], {"gidNumber": 10201})
        self.update.assert_called_once_with(dn, {"gidNumber": 10202})

    @patch("directory.services._next_number", return_value=12200)
    def test_last_group_removal_uses_an_unassigned_number(self, next_number):
        dn = self.move([])
        next_number.assert_called_once_with("gidNumber")
        self.update.assert_called_once_with(dn, {"gidNumber": 12200})

    def test_rollback_restores_the_previous_primary_group(self):
        dn = self.move([self.second], rollback=True)
        self.assertEqual(self.update.call_count, 2)
        self.update.assert_called_with(dn, {"gidNumber": 10201})

    def test_secondary_removal_and_external_primary_groups_are_preserved(self):
        self.move([self.first])
        self.person["gidNumber"] = 9000
        self.move([self.second])
        self.update.assert_not_called()
        dn = self.move([self.second], {"gidNumber": 9001})
        self.update.assert_called_once_with(dn, {"gidNumber": 9001})
