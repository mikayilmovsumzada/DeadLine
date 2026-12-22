"""
Açarlar, açıq kart, barmaq izi və kontaktlar.

Hər istifadəçinin bir "kimliyi" (Identity) var. Ona üç açar cütü daxildir:
  - RSA-3072      : klassik hibrid şifrələmə (v1-in RSA rejimi)
  - X25519        : müasir şifrələmə (standart rejim) və chat açar mübadiləsi
  - Ed25519       : rəqəmsal imza (mesajı kimin göndərdiyini sübut edir)

Gizli açarlar diskdə yalnız parolla şifrələnmiş halda saxlanır: parol scrypt ilə (yavaş, yaddaş tələb
edən funksiya, parol təxminlərini bahalı edir) açara çevrilir, açarlar AES-256-GCM ilə şifrələnir.
Açıq açarlar "kart" (card) faylında paylaşılır. Kartın barmaq izi onun bütün
açıq açarlarının SHA-256 xülasəsidir və açarın saxta olmadığını yoxlamaq üçündür.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519

from .errors import FormatError, KeyExistsError, PyEncryptError, WrongPassphrase

DEFAULT_HOME = Path(os.environ.get("PYENCRYPT_HOME", Path.home() / ".pyencrypt"))
IDENTITY_FILE = "identity.json"
CONTACTS_DIR = "contacts"
RSA_BITS = 3072
MIN_PASSPHRASE = 8
CARD_FORMAT = "pyencrypt-card-v1"
IDENTITY_FORMAT = "pyencrypt-identity-v2"
IDENTITY_FORMAT_V1 = "pyencrypt-identity-v1"   # köhnə: PKCS#8 (zəif PBKDF2), açılanda v2-yə yenilənir
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 17, 8, 1
MAX_SCRYPT_N = 2 ** 20

_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def format_fingerprint(digest: bytes) -> str:
    """İlk 16 bayt (128 bit) 4-hərfli qruplarla: 'A3F9 12C0 ...'."""
    hexed = digest[:16].hex().upper()
    return " ".join(hexed[i:i + 4] for i in range(0, len(hexed), 4))


def safe_name(name: str) -> str:
    """Kontakt adını fayl adı kimi təhlükəsiz edir (../ və s. path traversal-a qarşı)."""
    name = unicodedata.normalize("NFC", name).strip()
    cleaned = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in name)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")[:40]
    if not cleaned:
        raise PyEncryptError("Ad boş və ya yararsızdır.")
    return cleaned


@dataclass(frozen=True)
class Contact:
    """Açıq kart: paylaşmaq təhlükəsizdir."""
    name: str
    rsa_public: rsa.RSAPublicKey
    ed_public: ed25519.Ed25519PublicKey
    x_public: x25519.X25519PublicKey

    # --- barmaq izi ---
    def fingerprint_bytes(self) -> bytes:
        rsa_der = self.rsa_public.public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
        return hashlib.sha256(b"pyencrypt-card-v1\x00" + rsa_der
                              + self.ed_public.public_bytes(_RAW, _RAW_PUB)
                              + self.x_public.public_bytes(_RAW, _RAW_PUB)).digest()

    def fingerprint(self) -> str:
        return format_fingerprint(self.fingerprint_bytes())

    @property
    def key_id(self) -> bytes:
        """Şifrəli faylın başlığında alıcını tanımaq üçün 8 bayt."""
        return self.fingerprint_bytes()[:8]

    @property
    def relay_id(self) -> str:
        return self.fingerprint_bytes().hex()

    def ed_raw(self) -> bytes:
        return self.ed_public.public_bytes(_RAW, _RAW_PUB)

    # --- kart faylı ---
    def to_dict(self) -> dict:
        return {
            "format": CARD_FORMAT,
            "name": self.name,
            "rsa": self.rsa_public.public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
            "ed25519": _b64(self.ed_raw()),
            "x25519": _b64(self.x_public.public_bytes(_RAW, _RAW_PUB)),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2)

    @classmethod
    def from_dict(cls, data: dict) -> "Contact":
        try:
            if data.get("format") != CARD_FORMAT:
                raise FormatError("Bu DeadLine kartı deyil.")
            name = str(data["name"])[:80]
            rsa_pub = serialization.load_pem_public_key(data["rsa"].encode())
            if not isinstance(rsa_pub, rsa.RSAPublicKey) or rsa_pub.key_size < 2048:
                raise FormatError("Kartdakı RSA açarı yararsızdır (ən azı 2048 bit lazımdır).")
            ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(_unb64(data["ed25519"]))
            x_pub = x25519.X25519PublicKey.from_public_bytes(_unb64(data["x25519"]))
        except FormatError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise FormatError("Kart faylı zədələnib və ya natamamdır.") from exc
        return cls(name, rsa_pub, ed_pub, x_pub)

    @classmethod
    def from_json(cls, text: str) -> "Contact":
        try:
            return cls.from_dict(json.loads(text))
        except json.JSONDecodeError as exc:
            raise FormatError("Kart faylı JSON formatında deyil.") from exc


@dataclass
class Identity:
    """Sənin gizli açarların. Yalnız yaddaşda açıq saxlanır."""
    name: str
    rsa_private: rsa.RSAPrivateKey
    ed_private: ed25519.Ed25519PrivateKey
    x_private: x25519.X25519PrivateKey
    # qəbul olunmuş hs1 açarları (yalnız yaddaşda): köhnə qoşulma sorğusunun təkrarı rədd edilir
    seen_hs1: set[bytes] = field(default_factory=set, repr=False, compare=False)

    @classmethod
    def generate(cls, name: str) -> "Identity":
        return cls(
            name=name.strip()[:80] or "user",
            rsa_private=rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS),
            ed_private=ed25519.Ed25519PrivateKey.generate(),
            x_private=x25519.X25519PrivateKey.generate(),
        )

    @property
    def card(self) -> Contact:
        return Contact(self.name, self.rsa_private.public_key(), self.ed_private.public_key(),
                       self.x_private.public_key())

    def sign(self, message: bytes) -> bytes:
        return self.ed_private.sign(message)

    # --- disk ---
    def save(self, home: Path = DEFAULT_HOME, passphrase: str = "", overwrite: bool = False) -> Path:
        if len(passphrase) < MIN_PASSPHRASE:
            raise PyEncryptError(f"Parol ən azı {MIN_PASSPHRASE} simvol olmalıdır.")
        home = Path(home)
        path = home / IDENTITY_FILE
        if path.exists() and not overwrite:
            raise KeyExistsError(path)
        home.mkdir(parents=True, exist_ok=True)
        _write_private(path, json.dumps(self._seal(passphrase), ensure_ascii=False, indent=2))
        return path

    def _seal(self, passphrase: str) -> dict:
        raw = serialization.PrivateFormat.PKCS8
        plain = json.dumps({
            "rsa": _b64(self.rsa_private.private_bytes(serialization.Encoding.DER, raw, serialization.NoEncryption())),
            "ed25519": _b64(self.ed_private.private_bytes(_RAW, serialization.PrivateFormat.Raw,
                                                          serialization.NoEncryption())),
            "x25519": _b64(self.x_private.private_bytes(_RAW, serialization.PrivateFormat.Raw,
                                                        serialization.NoEncryption())),
        }).encode()
        salt, nonce = os.urandom(16), os.urandom(12)
        key = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(passphrase.encode("utf-8"))
        kdf = {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "salt": _b64(salt)}
        aad = _identity_aad(self.name, kdf)
        return {"format": IDENTITY_FORMAT, "name": self.name, "kdf": kdf, "nonce": _b64(nonce),
                "keys": _b64(AESGCM(key).encrypt(nonce, plain, aad))}

    @classmethod
    def load(cls, home: Path = DEFAULT_HOME, passphrase: str = "") -> "Identity":
        path = Path(home) / IDENTITY_FILE
        if not path.exists():
            raise PyEncryptError(f"Açar tapılmadı: {path}. Əvvəlcə 'init' əmri ilə açar yarat.")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise FormatError("identity.json zədələnib.") from exc
        if data.get("format") == IDENTITY_FORMAT_V1:
            identity = cls._load_v1(data, passphrase)
            identity.save(home, passphrase, overwrite=True)   # daha güclü formata yenilə
            return identity
        if data.get("format") != IDENTITY_FORMAT:
            raise FormatError("identity.json tanınmadı.")
        try:
            kdf = data["kdf"]
            n, r, p = int(kdf["n"]), int(kdf["r"]), int(kdf["p"])
            if kdf.get("name") != "scrypt" or not (2 ** 14 <= n <= MAX_SCRYPT_N) or r > 16 or p > 4:
                raise FormatError("identity.json-dakı parol parametrləri yararsızdır.")
            key = Scrypt(salt=_unb64(kdf["salt"]), length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))
            name = str(data.get("name", "user"))
            try:
                plain = AESGCM(key).decrypt(_unb64(data["nonce"]), _unb64(data["keys"]), _identity_aad(name, kdf))
            except InvalidTag as exc:
                raise WrongPassphrase() from exc
            keys = json.loads(plain)
            rsa_key = serialization.load_der_private_key(_unb64(keys["rsa"]), password=None)
            ed_key = ed25519.Ed25519PrivateKey.from_private_bytes(_unb64(keys["ed25519"]))
            x_key = x25519.X25519PrivateKey.from_private_bytes(_unb64(keys["x25519"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise FormatError("identity.json zədələnib.") from exc
        if not isinstance(rsa_key, rsa.RSAPrivateKey):
            raise FormatError("identity.json-dakı açar növləri gözlənilən deyil.")
        return cls(name, rsa_key, ed_key, x_key)

    @classmethod
    def _load_v1(cls, data: dict, passphrase: str) -> "Identity":
        secret = passphrase.encode("utf-8")
        try:
            keys = [serialization.load_pem_private_key(data[k].encode(), password=secret)
                    for k in ("rsa", "ed25519", "x25519")]
        except (ValueError, TypeError) as exc:
            raise WrongPassphrase() from exc
        except KeyError as exc:
            raise FormatError("identity.json zədələnib.") from exc
        rsa_key, ed_key, x_key = keys
        if not (isinstance(rsa_key, rsa.RSAPrivateKey) and isinstance(ed_key, ed25519.Ed25519PrivateKey)
                and isinstance(x_key, x25519.X25519PrivateKey)):
            raise FormatError("identity.json-dakı açar növləri gözlənilən deyil.")
        return cls(data.get("name", "user"), rsa_key, ed_key, x_key)

    @staticmethod
    def exists(home: Path = DEFAULT_HOME) -> bool:
        return (Path(home) / IDENTITY_FILE).exists()


def _identity_aad(name: str, kdf: dict) -> bytes:
    return json.dumps({"format": IDENTITY_FORMAT, "name": name, "kdf": kdf}, sort_keys=True).encode()


def _write_private(path: Path, text: str):
    """Faylı yalnız sahibinin oxuya biləcəyi icazə ilə yazır (Windows-da icazə nəzərə alınmır)."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, path)


class ContactBook:
    """Kontaktlar: home/contacts/<ad>.json. 'verified' = barmaq izi şəxsən yoxlanılıb."""

    def __init__(self, home: Path = DEFAULT_HOME):
        self.dir = Path(home) / CONTACTS_DIR

    def _path(self, name: str) -> Path:
        return self.dir / f"{safe_name(name)}.json"

    def add(self, contact: Contact, verified: bool = False, overwrite: bool = False) -> Path:
        self.dir.mkdir(parents=True, exist_ok=True)
        path = self._path(contact.name)
        if path.exists() and not overwrite:
            existing = self.get(contact.name)
            if existing.fingerprint_bytes() != contact.fingerprint_bytes():
                raise PyEncryptError(
                    f"'{contact.name}' adlı kontakt artıq var və AÇARLARI FƏRQLİDİR. Bu, açarın "
                    f"dəyişdirilməsi (MITM) ola bilər. Əmin deyilsənsə, əlavə etmə.")
        for other in self.all():
            if (other.ed_raw() == contact.ed_raw() and other.fingerprint_bytes() != contact.fingerprint_bytes()
                    and not (overwrite and self._path(other.name) == path)):
                raise PyEncryptError(
                    f"Bu kartın imza açarı artıq '{other.name}' kontaktına məxsusdur, qalan açarlar isə fərqlidir. "
                    f"Kart saxta ola bilər. Hansının əsl olduğunu sahibi ilə yoxla, səhv olanı sil.")
        # eyni açarlar yenidən əlavə olunanda əvvəlki təsdiq silinmir
        verified = bool(verified) or (path.exists() and self.is_verified(contact))
        data = contact.to_dict()
        data["verified"] = verified
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return path

    def get(self, name: str) -> Contact:
        path = self._path(name)
        if not path.exists():
            raise PyEncryptError(f"Kontakt tapılmadı: {name}")
        return Contact.from_json(path.read_text(encoding="utf-8"))

    def is_verified(self, contact: Contact) -> bool:
        path = self._path(contact.name)
        if not path.exists():
            return False
        data = json.loads(path.read_text(encoding="utf-8"))
        return bool(data.get("verified")) and Contact.from_dict(data).fingerprint_bytes() == contact.fingerprint_bytes()

    def set_verified(self, name: str, verified: bool = True):
        path = self._path(name)
        data = json.loads(path.read_text(encoding="utf-8"))
        data["verified"] = verified
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def remove(self, name: str):
        self._path(name).unlink(missing_ok=True)

    def all(self) -> list[Contact]:
        if not self.dir.exists():
            return []
        result = []
        for path in sorted(self.dir.glob("*.json")):
            try:
                result.append(Contact.from_json(path.read_text(encoding="utf-8")))
            except FormatError:
                continue
        return result

    def find_by_key_id(self, key_id: bytes) -> Contact | None:
        return next((c for c in self.all() if c.key_id == key_id), None)

    def find_by_ed(self, ed_raw: bytes) -> Contact | None:
        """İmzalayanı tapır. Eyni imza açarlı fərqli kartlar varsa, yalnız tək təsdiqlənmiş olan qəbul edilir."""
        matches = [c for c in self.all() if c.ed_raw() == ed_raw]
        if len({c.fingerprint_bytes() for c in matches}) > 1:
            matches = [c for c in matches if self.is_verified(c)]
            if len({c.fingerprint_bytes() for c in matches}) != 1:
                return None
        return matches[0] if matches else None

    def find_by_relay_id(self, relay_id: str) -> Contact | None:
        return next((c for c in self.all() if c.relay_id == relay_id), None)
