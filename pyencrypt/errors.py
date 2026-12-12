"""PY-Encrypt xətaları. Mesajlar istifadəçiyə göstərilə bilər, sirr ehtiva etmir."""


class PyEncryptError(Exception):
    """Bütün PY-Encrypt xətalarının əsası."""


class WrongPassphrase(PyEncryptError):
    def __init__(self):
        super().__init__("Parol səhvdir.")


class KeyExistsError(PyEncryptError):
    def __init__(self, path):
        super().__init__(f"Açarlar artıq mövcuddur: {path}. Üzərinə yazmaq köhnə mesajları həmişəlik "
                         f"açılmaz edər. Həqiqətən istəyirsənsə, --force istifadə et.")


class FormatError(PyEncryptError):
    """Fayl PY-Encrypt formatında deyil, zədələnib və ya dəstəklənməyən versiyadır."""


class NotARecipient(PyEncryptError):
    def __init__(self):
        super().__init__("Bu mesaj sənin açarın üçün şifrələnməyib.")


class DecryptionError(PyEncryptError):
    """Deşifrə alınmadı. Səbəbi qəsdən dəqiqləşdirilmir (hücumçuya ipucu verməmək üçün)."""

    def __init__(self, message="Mesaj açıla bilmədi: açar uyğun deyil və ya məlumat yolda dəyişdirilib."):
        super().__init__(message)


class ProtocolError(PyEncryptError):
    """Chat protokolunda gözlənilməz və ya saxta mesaj."""
