"""
PY-Encrypt fayl formatı (PYE1): hibrid şifrələmə + imza + hissə-hissə (stream) şifrələmə.

Quruluş:
    BAŞLIQ (açıq, amma hər hissənin GCM möhürünə AAD kimi daxildir):
        "PYE1" | versiya (1) | alqoritm (1) | bayraqlar (1) | alıcı sayı (1)
        hər alıcı üçün: key_id (8) | uzunluq (2) | bağlanmış fayl açarı
        nonce prefiksi (7)
    HİSSƏLƏR: uzunluq (4) | AES-256-GCM şifrəli mətn + 16 baytlıq möhür
        nonce = prefiks (7) | sayğac (4) | son hissə? (1)
    İmzalıdırsa, son hissə imza blokudur (o da şifrəlidir):
        imzalayanın Ed25519 açarı (32) | Ed25519 imzası (64)

Nə qoruyur:
    - Məzmun: yalnız alıcılar açar (AES-256-GCM, təsadüfi fayl açarı)
    - Bütövlük: hər hissə GCM ilə möhürlənir; başlıq AAD-dədir
    - Sıra / kəsilmə / əlavə: sayğac və "son hissə" bayrağı nonce-dadır
    - Göndərən: Ed25519 imzası başlığı (alıcıları) və bütün mətni əhatə edir

Alqoritmlər:
    ALG_X25519 (standart): hər alıcıya müvəqqəti X25519 + HKDF-SHA256 + AES-GCM ilə açar bağlanır
    ALG_RSA:               RSA-OAEP (SHA-256) ilə açar bağlanır
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import os
import re
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import DecryptionError, FormatError, NotARecipient, PyEncryptError
from .keys import Contact, ContactBook, Identity

MAGIC = b"PYE1"
VERSION = 1
ALG_RSA = 1
ALG_X25519 = 2
ALG_NAMES = {ALG_RSA: "RSA-3072-OAEP", ALG_X25519: "X25519"}
FLAG_SIGNED = 0x01

CHUNK_SIZE = 64 * 1024
MAX_CHUNK = 1024 * 1024 + 16          # zərərli fayl yaddaşı doldurmasın deyə yuxarı hədd
MAX_RECIPIENTS = 16
MAX_WRAPPED = 1024
NONCE_PREFIX = 7
TAG = 16
SIG_BLOCK = 32 + 64

ARMOR_BEGIN = "-----BEGIN PYENCRYPT MESSAGE-----"
ARMOR_END = "-----END PYENCRYPT MESSAGE-----"

_WRAP_INFO = b"pyencrypt-v1 x25519 key wrap"
_WRAP_AAD = b"pyencrypt-v1 key wrap"
_SIG_CONTEXT = b"pyencrypt-v1 signature\x00"
_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw


@dataclass
class DecryptResult:
    algorithm: str
    signed: bool
    signer: Contact | None = None          # kontaktlarda tapılıbsa
    signer_key: bytes | None = None        # imzalayanın Ed25519 açıq açarı
    signer_verified: bool = False          # barmaq izi şəxsən təsdiqlənibmi

    def signer_label(self) -> str:
        if not self.signed:
            return "İmzasız: göndərəni təsdiqləmək mümkün deyil."
        if self.signer is None:
            short = hashlib.sha256(self.signer_key or b"").hexdigest()[:16].upper()
            return f"İmza düzgündür, amma imzalayan kontaktlarında yoxdur (Ed25519: {short})."
        mark = "barmaq izi təsdiqlənib" if self.signer_verified else "barmaq izi HƏLƏ təsdiqlənməyib"
        return f"İmzalayan: {self.signer.name} ({mark})."


# ---------------------------------------------------------------------------
# Fayl açarının alıcılar üçün bağlanması
# ---------------------------------------------------------------------------

def _wrap_x25519(file_key: bytes, recipient: Contact) -> bytes:
    eph = x25519.X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(_RAW, _RAW_PUB)
    rcpt_pub = recipient.x_public.public_bytes(_RAW, _RAW_PUB)
    kek = HKDF(hashes.SHA256(), 32, salt=eph_pub + rcpt_pub, info=_WRAP_INFO).derive(eph.exchange(recipient.x_public))
    return eph_pub + AESGCM(kek).encrypt(b"\x00" * 12, file_key, _WRAP_AAD)  # kek bir dəfəlikdir


def _unwrap_x25519(wrapped: bytes, identity: Identity) -> bytes:
    if len(wrapped) != 32 + 32 + TAG:
        raise DecryptionError()
    eph_pub, sealed = wrapped[:32], wrapped[32:]
    my_pub = identity.x_private.public_key().public_bytes(_RAW, _RAW_PUB)
    try:
        shared = identity.x_private.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
    except ValueError as exc:  # aşağı tərtibli (low-order) nöqtə hücumu
        raise DecryptionError() from exc
    kek = HKDF(hashes.SHA256(), 32, salt=eph_pub + my_pub, info=_WRAP_INFO).derive(shared)
    try:
        return AESGCM(kek).decrypt(b"\x00" * 12, sealed, _WRAP_AAD)
    except InvalidTag as exc:
        raise DecryptionError() from exc


_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _wrap_rsa(file_key: bytes, recipient: Contact) -> bytes:
    return recipient.rsa_public.encrypt(file_key, _OAEP)


def _unwrap_rsa(wrapped: bytes, identity: Identity) -> bytes:
    try:
        key = identity.rsa_private.decrypt(wrapped, _OAEP)
    except ValueError as exc:
        raise DecryptionError() from exc
    if len(key) != 32:
        raise DecryptionError()
    return key


# ---------------------------------------------------------------------------
# Başlıq
# ---------------------------------------------------------------------------

def _build_header(alg: int, flags: int, recipients: list[tuple[bytes, bytes]], prefix: bytes) -> bytes:
    out = bytearray(MAGIC + bytes([VERSION, alg, flags, len(recipients)]))
    for key_id, wrapped in recipients:
        out += key_id + struct.pack(">H", len(wrapped)) + wrapped
    out += prefix
    return bytes(out)


def _read_exact(src: BinaryIO, n: int) -> bytes:
    data = src.read(n)
    if len(data) != n:
        raise FormatError("Fayl gözləniləndən qısadır (zədələnib və ya kəsilib).")
    return data


def _parse_header(src: BinaryIO):
    fixed = _read_exact(src, 8)
    if fixed[:4] != MAGIC:
        raise FormatError("Bu, PY-Encrypt faylı deyil.")
    version, alg, flags, count = fixed[4], fixed[5], fixed[6], fixed[7]
    if version != VERSION:
        raise FormatError(f"Dəstəklənməyən versiya: {version}.")
    if alg not in ALG_NAMES:
        raise FormatError("Naməlum alqoritm.")
    if flags & ~FLAG_SIGNED:
        raise FormatError("Naməlum bayraqlar.")
    if not 1 <= count <= MAX_RECIPIENTS:
        raise FormatError("Alıcı sayı yararsızdır.")
    raw = bytearray(fixed)
    recipients = []
    for _ in range(count):
        key_id = _read_exact(src, 8)
        (length,) = struct.unpack(">H", _read_exact(src, 2))
        if not 0 < length <= MAX_WRAPPED:
            raise FormatError("Başlıq zədələnib.")
        wrapped = _read_exact(src, length)
        recipients.append((key_id, wrapped))
        raw += key_id + struct.pack(">H", length) + wrapped
    prefix = _read_exact(src, NONCE_PREFIX)
    raw += prefix
    return bytes(raw), alg, flags, recipients, prefix


def _nonce(prefix: bytes, counter: int, last: bool) -> bytes:
    if counter >= 2 ** 32:
        raise PyEncryptError("Fayl çox böyükdür.")
    return prefix + counter.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


def _signature_message(header: bytes, plaintext_hash: bytes) -> bytes:
    return _SIG_CONTEXT + hashlib.sha256(header).digest() + plaintext_hash


# ---------------------------------------------------------------------------
# Şifrələmə
# ---------------------------------------------------------------------------

def encrypt_stream(src: BinaryIO, dst: BinaryIO, recipients: list[Contact], *, alg: int = ALG_X25519,
                   signer: Identity | None = None, chunk_size: int = CHUNK_SIZE) -> None:
    if not recipients:
        raise PyEncryptError("Ən azı bir alıcı lazımdır.")
    if len(recipients) > MAX_RECIPIENTS:
        raise PyEncryptError(f"Ən çox {MAX_RECIPIENTS} alıcı ola bilər.")
    if not 1 <= chunk_size <= MAX_CHUNK - TAG:
        raise PyEncryptError("Hissə ölçüsü yararsızdır.")
    if alg not in ALG_NAMES:
        raise PyEncryptError("Naməlum alqoritm.")

    unique = {c.key_id: c for c in recipients}  # eyni alıcı iki dəfə yazılmasın
    file_key = AESGCM.generate_key(bit_length=256)
    wrap = _wrap_x25519 if alg == ALG_X25519 else _wrap_rsa
    slots = [(kid, wrap(file_key, c)) for kid, c in unique.items()]
    prefix = os.urandom(NONCE_PREFIX)
    flags = FLAG_SIGNED if signer else 0
    header = _build_header(alg, flags, slots, prefix)
    dst.write(header)

    aes = AESGCM(file_key)
    hasher = hashlib.sha256()
    counter = 0

    def emit(chunk: bytes, last: bool):
        nonlocal counter
        sealed = aes.encrypt(_nonce(prefix, counter, last), chunk, header)
        dst.write(struct.pack(">I", len(sealed)) + sealed)
        counter += 1

    pending = src.read(chunk_size)
    while True:
        nxt = src.read(chunk_size)
        hasher.update(pending)
        if not nxt:
            emit(pending, last=signer is None)
            break
        emit(pending, last=False)
        pending = nxt

    if signer is not None:
        signature = signer.sign(_signature_message(header, hasher.digest()))
        emit(signer.ed_private.public_key().public_bytes(_RAW, _RAW_PUB) + signature, last=True)


# ---------------------------------------------------------------------------
# Deşifrə
# ---------------------------------------------------------------------------

def _read_chunk(src: BinaryIO) -> bytes | None:
    head = src.read(4)
    if not head:
        return None
    if len(head) != 4:
        raise DecryptionError()
    (length,) = struct.unpack(">I", head)
    if not TAG <= length <= MAX_CHUNK:
        raise DecryptionError()
    data = src.read(length)
    if len(data) != length:
        raise DecryptionError()
    return data


def peek_info(src: BinaryIO) -> tuple[str, bool, list[bytes]]:
    """Açmadan başlığı oxuyur: alqoritm, imzalıdırmı, alıcıların key_id-ləri."""
    _raw, alg, flags, recipients, _prefix = _parse_header(src)
    return ALG_NAMES[alg], bool(flags & FLAG_SIGNED), [kid for kid, _ in recipients]


def decrypt_stream(src: BinaryIO, dst: BinaryIO, identity: Identity,
                   contacts: ContactBook | None = None, require_signature: bool = False) -> DecryptResult:
    header, alg, flags, recipients, prefix = _parse_header(src)
    signed = bool(flags & FLAG_SIGNED)
    if require_signature and not signed:
        raise DecryptionError("Mesaj imzasızdır, amma imza tələb olunur.")

    my_id = identity.card.key_id
    slot = next((w for kid, w in recipients if kid == my_id), None)
    if slot is None:
        raise NotARecipient()
    file_key = (_unwrap_x25519 if alg == ALG_X25519 else _unwrap_rsa)(slot, identity)
    aes = AESGCM(file_key)
    hasher = hashlib.sha256()

    counter = 0
    current = _read_chunk(src)
    if current is None:
        raise DecryptionError()
    sig_plain = None
    while current is not None:
        nxt = _read_chunk(src)
        last = nxt is None
        try:
            plain = aes.decrypt(_nonce(prefix, counter, last), current, header)
        except InvalidTag as exc:
            raise DecryptionError() from exc
        counter += 1
        if signed and last:
            sig_plain = plain
        else:
            hasher.update(plain)
            dst.write(plain)
        current = nxt

    result = DecryptResult(algorithm=ALG_NAMES[alg], signed=signed)
    if signed:
        if sig_plain is None or len(sig_plain) != SIG_BLOCK:
            raise DecryptionError("İmza bloku zədələnib.")
        signer_key, signature = sig_plain[:32], sig_plain[32:]
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(signer_key).verify(
                signature, _signature_message(header, hasher.digest()))
        except (InvalidSignature, ValueError) as exc:
            raise DecryptionError("İmza yanlışdır: mesaj saxta və ya dəyişdirilmiş ola bilər.") from exc
        result.signer_key = signer_key
        if signer_key == identity.ed_private.public_key().public_bytes(_RAW, _RAW_PUB):
            result.signer, result.signer_verified = identity.card, True
        elif contacts is not None:
            result.signer = contacts.find_by_ed(signer_key)
            result.signer_verified = bool(result.signer and contacts.is_verified(result.signer))
    return result


# ---------------------------------------------------------------------------
# Rahat funksiyalar: baytlar, mətn (armor), fayllar
# ---------------------------------------------------------------------------

def encrypt_bytes(data: bytes, recipients: list[Contact], **kwargs) -> bytes:
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, recipients, **kwargs)
    return out.getvalue()


def decrypt_bytes(blob: bytes, identity: Identity, contacts: ContactBook | None = None,
                  **kwargs) -> tuple[bytes, DecryptResult]:
    out = io.BytesIO()
    result = decrypt_stream(io.BytesIO(blob), out, identity, contacts, **kwargs)
    return out.getvalue(), result


def armor(blob: bytes) -> str:
    body = base64.b64encode(blob).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join([ARMOR_BEGIN, *lines, ARMOR_END])


def dearmor(text: str) -> bytes:
    text = text.strip()
    if ARMOR_BEGIN in text:
        start = text.index(ARMOR_BEGIN) + len(ARMOR_BEGIN)
        end = text.find(ARMOR_END, start)
        if end == -1:
            raise FormatError("Mesajın sonu ('END') tapılmadı.")
        text = text[start:end]
    try:
        return base64.b64decode(re.sub(r"\s+", "", text), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FormatError("Mətn düzgün base64 deyil.") from exc


def encrypt_text(text: str, recipients: list[Contact], **kwargs) -> str:
    return armor(encrypt_bytes(text.encode("utf-8"), recipients, **kwargs))


def decrypt_text(armored: str, identity: Identity, contacts: ContactBook | None = None,
                 **kwargs) -> tuple[str, DecryptResult]:
    data, result = decrypt_bytes(dearmor(armored), identity, contacts, **kwargs)
    try:
        return data.decode("utf-8"), result
    except UnicodeDecodeError as exc:
        raise PyEncryptError("Mesaj mətn deyil (bəlkə fayldır?). 'decrypt -i ... -o ...' istifadə et.") from exc


def _atomic_output(path: Path):
    """Nəticə əvvəlcə müvəqqəti fayla yazılır; uğurlu olmasa, yarımçıq/saxta fayl qalmır."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".pyencrypt-", dir=path.parent)
    return os.fdopen(fd, "wb"), Path(tmp)


def encrypt_file(src: Path, dst: Path, recipients: list[Contact], **kwargs) -> None:
    src, dst = Path(src), Path(dst)
    out, tmp = _atomic_output(dst)
    try:
        with open(src, "rb") as fin, out:
            encrypt_stream(fin, out, recipients, **kwargs)
        os.replace(tmp, dst)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def decrypt_file(src: Path, dst: Path, identity: Identity, contacts: ContactBook | None = None,
                 **kwargs) -> DecryptResult:
    src, dst = Path(src), Path(dst)
    out, tmp = _atomic_output(dst)
    try:
        with open(src, "rb") as fin, out:
            result = decrypt_stream(fin, out, identity, contacts, **kwargs)
        os.replace(tmp, dst)
        return result
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
