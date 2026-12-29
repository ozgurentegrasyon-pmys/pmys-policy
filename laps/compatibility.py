import re


ACCOUNT = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")


def rotation_problem(policy, account, *, renamed=False):
    if not account:
        return "Hedef hesap belirlenemedi. Yerel hesap adını parola politikasında belirtin."
    if not ACCOUNT.fullmatch(account):
        return "Hesap adı geçersiz. Parola politikasını ve atamadaki hesap adını kontrol edin."
    if not policy:
        return ""
    if not 16 <= policy.length <= 128:
        return "Parola politikasında uzunluğu 16 ile 128 karakter arasında ayarlayın."
    if policy.rename_admin and not renamed:
        return "Ajan hesap adını değiştiremiyor. Politikada mevcut yerel hesabı seçip yeniden adlandırmayı kaldırın."
    if policy.post_auth_action != "none" or policy.rotate_on_unlock:
        return "Parola politikasındaki desteklenmeyen yenileme ve oturum işlemlerini kaldırın."
    if policy.allow_plaintext_backup or policy.backup_directory != "db":
        return "Parola politikasında şifreli sunucu kaydını seçin."
    if not any((policy.use_upper, policy.use_lower, policy.use_digits, policy.use_symbols)):
        return "Parola politikasında en az bir karakter türü seçin."
    if not 0 <= policy.rotation_days <= 3650:
        return "Yenileme aralığını 0 ile 3650 gün arasında ayarlayın."
    return ""
