import ipaddress
import re

NUMBERS = {
    "max_inactive_days": (1, 365),
    "minute": (1, 1440),
    "max_days": (1, 3650),
    "MaxAuthTries": (1, 10),
    "MaxSessions": (1, 100),
    "Port": (1, 65535),
    "LoginGraceTime": (1, 600),
    "ClientAliveCountMax": (0, 20),
    "ClientAliveInterval": (1, 3600),
    "root_unlock_time": (1, 86400),
    "unlock_time": (1, 86400),
    "deny": (1, 20),
    "difok": (1, 32),
    "minlen": (8, 128),
    "maxrepeat": (1, 32),
    "minclass": (1, 4),
    "dcredit": (-8, 0),
    "ucredit": (-8, 0),
    "lcredit": (-8, 0),
    "ocredit": (-8, 0),
    "remember": (1, 128),
}
CIPHERS = {
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "chacha20-poly1305@openssh.com",
}
PACKAGES = {"htop", "nano", "vim", "curl", "tmux", "chrony", "systemd-timesyncd"}
REMOVALS = {"nis", "rsh-client", "talk", "telnet", "inetutils-telnet"}
ENUMS = {
    "enable": {"True", "true", "yes", "1"},
    "level": {"INFO", "VERBOSE"},
    "algo": {"sha512", "yescrypt"},
    "algoritma": {"SHA512", "YESCRYPT", "sha512", "yescrypt"},
}
NTP_CONTROLS = (
    "apply_systemd_timesyncd_authorized_timeserver",
    "apply_chrony_authorized_timeserver",
)
FIELDS = {
    "apply_min_password_days": ("value",),
    "apply_password_warn_days": ("value",),
    "apply_inactive_password_lock": ("max_inactive_days",),
    "audit_gpg_keys": ("allowed_fingerprints",),
    "apply_password_expiration": ("max_days",),
    "apply_auto_lock_screen": ("minute",),
    "apply_screensaver_timeout": ("minute",),
    "apply_sshd_banner": ("BannerMessage",),
    "apply_sshd_access": ("AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups"),
    "apply_sshd_ciphers": ("ciphers",),
    "apply_ssh_client_alive": ("ClientAliveCountMax", "ClientAliveInterval"),
    "apply_sshd_maxauthtries": ("MaxAuthTries",),
    "apply_sshd_maxsessions": ("MaxSessions",),
    "apply_sshd_maxstartups": ("MaxStartups",),
    "apply_ssh_key_authentication": ("enable",),
    "apply_ssh_port_change": ("Port",),
    "apply_sshd_logingracetime": ("LoginGraceTime",),
    "apply_sshd_loglevel": ("level",),
    "apply_root_account_lock": ("root_unlock_time",),
    "apply_unlock_time": ("unlock_time",),
    "apply_pw_complexity": ("dcredit", "lcredit", "ocredit", "ucredit", "minclass"),
    "apply_failed_attempts_lockout": ("deny",),
    "apply_pwquality_difok": ("difok",),
    "apply_min_password_length": ("minlen",),
    "apply_maxrepeat": ("maxrepeat",),
    "apply_maxsequence": ("value",),
    "apply_dictcheck": ("value",),
    "apply_enforcing": ("value",),
    "apply_pam_unix_strong_hash": ("algo",),
    "apply_password_hashing_algorithm": ("algoritma",),
    "check_package_pinning": ("package", "version"),
    "check_required_software": ("required",),
    "ensure_package_is_removed": ("package_names",),
    "check_module_disabled": ("module_name",),
    "check_network_module_disabled": ("module_name",),
    "configure_sysctl_parameter": ("keys", "value"),
    "configure_message_of_the_day": ("banner_text",),
    "configure_local_login_banner": ("banner_text",),
    "configure_remote_login_banner": ("banner_text",),
}
for name in NTP_CONTROLS:
    FIELDS[name] = ("ntp_server", "fallback_servers")
for name in (
    "apply_password_history_remember",
    "apply_password_history_enforce_for_root",
    "apply_password_history_use_authtok",
):
    FIELDS[name] = ("remember",)

FILESYSTEM_MODULES = frozenset(
    {
        "cramfs",
        "freevxfs",
        "hfs",
        "hfsplus",
        "jffs2",
        "overlay",
        "squashfs",
        "udf",
        "usb_storage",
    }
)
NETWORK_MODULES = frozenset({"dccp", "sctp", "rds", "tipc"})
SYSCTLS = {
    "net.ipv4.ip_forward": 0,
    "net.ipv6.conf.all.forwarding": 0,
    "net.ipv4.icmp_echo_ignore_broadcasts": 1,
    "net.ipv4.icmp_ignore_bogus_error_responses": 1,
    "net.ipv4.tcp_syncookies": 1,
}
for family, keys in (
    (
        "ipv4",
        {
            "accept_redirects": 0,
            "secure_redirects": 0,
            "rp_filter": 1,
            "accept_source_route": 0,
            "log_martians": 1,
        },
    ),
    ("ipv6", {"accept_redirects": 0, "accept_source_route": 0, "accept_ra": 0}),
):
    for kind in ("all", "default"):
        SYSCTLS.update({f"net.{family}.conf.{kind}.{key}": value for key, value in keys.items()})


def normalized_server_name(value):
    if (
        not isinstance(value, str)
        or len(value) > 253
        or not re.fullmatch(r"[A-Za-z0-9:.\-]+", value)
    ):
        raise ValueError("Geçersiz NTP sunucu adresi.")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in value.split(".")
        ):
            raise ValueError("Geçersiz NTP sunucu adresi.") from None
        return value.lower()


FILE_LIMITS = {
    "/etc/passwd": ("root", "644"),
    "/etc/group": ("root", "644"),
    "/etc/shadow": ("shadow", "640"),
    "/etc/gshadow": ("shadow", "640"),
}
MOUNT_LIMITS = {
    "/tmp": ("nodev", "nosuid", "noexec"),
    "/home": ("nodev", "nosuid"),
    "/var": ("nodev", "nosuid"),
}


def restricted_parameters(name, values):
    if name == "enforce_file_permissions":
        path = values.get("file_path")
        if isinstance(path, str) and path in FILE_LIMITS:
            group, limit = FILE_LIMITS[path]
            expected = dict(file_path=path, owner="root", group=group, permissions=limit)
            if values == expected:
                return expected
        raise ValueError("Yalnızca tanımlı hesap dosyaları ve izin sınırları kullanılabilir.")
    if name == "check_shared_directory_permissions":
        if set(values) != {"directory", "owner", "group", "permissions"} or not all(
            isinstance(v, str) for v in values.values()
        ):
            raise ValueError("Paylaşım dizinini, sahibi, grubu ve izinleri belirtin.")
        path = values["directory"].removesuffix("/")
        owner = values["owner"]
        if (
            not all(
                re.fullmatch("[a-z_][a-z0-9_.-]{0,31}", v)
                and v not in {"root", "nobody", "nogroup"}
                for v in (owner, values["group"])
            )
            or not (path.startswith(f"/home/{owner}/") or path == "/srv/paylasim")
            or len(path) > 512
            or not all(re.fullmatch(r"[\w-][\w .-]{0,127}", part) for part in path.split("/")[3:])
            or values["permissions"] not in ("700", "750", "770")
        ):
            raise ValueError(
                "Kullanıcının ev dizininde bir alt klasör veya /srv/paylasim dizinini seçin."
            )
        return {**values, "directory": path}
    if name == "enforce_mount_option":
        target = values.get("mount_point")
        if (
            set(values) != {"mount_point", "mount_option"}
            or not isinstance(target, str)
            or values["mount_option"] not in MOUNT_LIMITS.get(target, ())
        ):
            raise ValueError("Bağlama noktası veya seçeneği desteklenmiyor.")
        return dict(values)
    if name in ("apply_root_umask", "apply_umask"):
        key = "desired_umask" if name == "apply_root_umask" else "value"
        mask = values.get(key, "027")
        if set(values) - {key} or mask not in ("027", "0027", "077", "0077"):
            raise ValueError("İzin maskesi 027 veya 077 olmalıdır.")
        return {key: mask}
    if name == "apply_timesyncd_service":
        daemon = values.get("preferred_daemon", "systemd-timesyncd")
        if set(values) - {"preferred_daemon"} or daemon not in ("systemd-timesyncd", "chrony"):
            raise ValueError("Geçersiz zaman eşitleme hizmeti.")
        return {"preferred_daemon": daemon}
    return None


def checked(name, username, parameters):
    if username and (
        not isinstance(username, str)
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}[$]?", username)
    ):
        raise ValueError("Geçersiz kullanıcı adı.")
    if not isinstance(parameters, dict):
        raise ValueError("Politika parametreleri nesne olmalıdır.")
    restricted = restricted_parameters(name, parameters)
    if restricted is not None:
        return restricted
    normalized = {}
    for original, value in parameters.items():
        key = {
            "min_remember": "remember",
            "maxsessions": "MaxSessions",
            "package_name": "package_names",
            "key": "keys",
        }.get(original, original)
        if key in normalized or key not in FIELDS.get(name, ()):
            raise ValueError("Desteklenmeyen politika parametresi.")
        if key in NUMBERS:
            lo, hi = NUMBERS[key]
            valid = re.fullmatch(r"-?[0-9]{1,6}", str(value)) and lo <= int(value) <= hi
        elif key in ENUMS:
            valid = str(value) in ENUMS[key]
            value = str(value)
        elif key in ("banner_text", "BannerMessage"):
            valid = isinstance(value, str) and 0 < len(value) <= 1024 and value.isprintable()
        elif key in ("AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups"):
            valid = (
                isinstance(value, str)
                and len(value) <= 500
                and all(re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", part) for part in value.split(" "))
            )
        elif key == "ciphers":
            valid = (
                isinstance(value, str)
                and 0 < len(value) <= 250
                and set(value.split(",")) <= CIPHERS
            )
        elif key == "MaxStartups":
            valid = (
                isinstance(value, str)
                and re.fullmatch(r"[1-9][0-9]{0,2}:(?:[1-9][0-9]?|100):[1-9][0-9]{0,2}", value)
                and int(value.split(":")[0]) <= int(value.split(":")[2])
            )
        elif key == "value":
            lo, hi = {
                "apply_maxsequence": (1, 32),
                "apply_min_password_days": (0, 365),
                "apply_password_warn_days": (0, 365),
                "configure_sysctl_parameter": (0, 1),
            }.get(name, (1, 1))
            valid = re.fullmatch(r"[0-9]{1,3}", str(value)) and lo <= int(value) <= hi
        elif key == "ntp_server":
            value = normalized_server_name(value)
            valid = True
        elif key == "allowed_fingerprints":
            valid = (
                isinstance(value, list)
                and 0 < len(value) <= 64
                and all(
                    isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", v)
                    for v in value
                )
            )
        elif key == "fallback_servers":
            if isinstance(value, str):
                if not re.fullmatch(r"[A-Za-z0-9:.\- ]*", value):
                    raise ValueError("Geçersiz NTP sunucu listesi.")
                value = value.split()
            valid = isinstance(value, list) and len(value) <= 8
            if valid:
                value = [normalized_server_name(server) for server in value]
        elif key in ("package_names", "required", "keys"):
            value = [value] if isinstance(value, str) else value
            choices = (
                REMOVALS if key == "package_names" else PACKAGES if key == "required" else SYSCTLS
            )
            valid = (
                isinstance(value, list)
                and 1 <= len(value) <= 32
                and all(isinstance(i, str) and i in choices for i in value)
            )
        elif key == "package":
            valid = isinstance(value, str) and value in PACKAGES
        elif key == "version":
            valid = isinstance(value, str) and (
                value == "installed-or-candidate"
                or re.fullmatch(r"[0-9][0-9a-zA-Z.+:~_-]{0,65}", value)
            )
        elif key == "module_name":
            options = FILESYSTEM_MODULES if name == "check_module_disabled" else NETWORK_MODULES
            valid = isinstance(value, str) and value in options
        else:
            valid = False
        if not valid:
            raise ValueError("Politika parametresinin değeri geçersiz.")
        normalized[key] = value
    if name == "configure_sysctl_parameter":
        if (
            "keys" not in normalized
            or "value" not in normalized
            or any(SYSCTLS[k] != int(normalized["value"]) for k in normalized["keys"])
        ):
            raise ValueError("Çekirdek ayarı güvenli değerle eşleşmiyor.")
    return normalized
