from django.test import SimpleTestCase
from rest_framework.exceptions import ValidationError

from policy.parameters import assignment_warning, validate_parameters


class RequiredValueTests(SimpleTestCase):
    def test_incomplete_rules_are_rejected_before_assignment(self):
        for kind, values in (
            ("check_package_pinning", {"package": "htop"}),
            ("check_required_software", {}),
            ("check_module_disabled", {}),
            ("ensure_package_is_removed", {}),
            ("configure_message_of_the_day", {"banner_text": "  "}),
            (
                "apply_systemd_timesyncd_authorized_timeserver",
                {"fallback_servers": ["time.example.org"]},
            ),
            ("apply_chrony_authorized_timeserver", {}),
            ("audit_gpg_keys", {}),
            ("apply_sshd_access", {}),
            ("apply_sshd_ciphers", {}),
        ):
            with self.subTest(kind=kind):
                self.assertTrue(assignment_warning(values, kind))
                with self.assertRaises(ValidationError):
                    validate_parameters(kind, values, {})

    def test_valid_settings_are_preserved(self):
        for kind, values in (
            ("apply_sshd_access", {"DenyUsers": "fixture"}),
            ("check_required_software", {"required": ["htop"]}),
            ("check_package_pinning", {"package": "htop", "version": "installed-or-candidate"}),
            ("enforce_mount_option", {"mount_point": "/tmp", "mount_option": "nodev"}),
            ("apply_timesyncd_service", {"preferred_daemon": "chrony"}),
            (
                "check_shared_directory_permissions",
                {
                    "directory": "/srv/paylasim/",
                    "owner": "fixture",
                    "group": "fixture",
                    "permissions": "750",
                },
            ),
            ("apply_ensure_shell_timeout", {}),
            ("apply_root_umask", {"desired_umask": "0027"}),
            (
                "enforce_file_permissions",
                {"file_path": "/etc/group", "owner": "root", "group": "root", "permissions": "644"},
            ),
        ):
            with self.subTest(kind=kind):
                self.assertFalse(assignment_warning(values, kind))
                self.assertEqual(validate_parameters(kind, values, {}), values)

    def test_only_catalog_targets_are_allowed(self):
        for kind, values in (
            ("enforce_mount_option", {"mount_point": "/var", "mount_option": "noexec"}),
            (
                "enforce_file_permissions",
                {"file_path": "/etc/group", "owner": "root", "group": "root", "permissions": "666"},
            ),
            ("apply_timesyncd_service", {"preferred_daemon": "ntp"}),
            ("apply_root_umask", {"desired_umask": "0022"}),
            ("apply_umask", {"value": "000"}),
            (
                "check_shared_directory_permissions",
                {
                    "directory": "/srv/other",
                    "owner": "fixture",
                    "group": "fixture",
                    "permissions": "750",
                },
            ),
        ):
            with self.subTest(kind=kind), self.assertRaises(ValidationError):
                validate_parameters(kind, values, {})
