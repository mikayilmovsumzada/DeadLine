"""
Uçdan-uca şifrəli chat protokolu (şəbəkədən asılı deyil).

Əl sıxma (handshake), hər qoşulmada yenidən:
    A → B  hs1: müvəqqəti X25519 açarı eA + A-nın Ed25519 imzası
    B → A  hs2: müvəqqəti X25519 açarı eB + B-nin imzası (eA-nı da əhatə edir)
    hər iki tərəf: X25519(eA, eB) → HKDF-SHA256 → iki istiqamət üçün iki AES-256-GCM açarı

Nəyi təmin edir:
    - Məzmun yalnız iki tərəfdə açılır (server yalnız şifrəli mətn görür)
    - İmzalar + barmaq izinin yoxlanması: açar dəyişdirmə (MITM) hücumuna qarşı
    - Forward secrecy: müvəqqəti açarlar söhbətdən sonra silinir; gizli açar sonra
      oğurlansa belə, köhnə tutulmuş trafik açılmır
    - Replay / sıra: hər mesajın sayğacı var, yalnız növbəti gözlənilən qəbul olunur
    - Metadata: mesajlar 256 baytlıq bloklara doldurulur (uzunluq gizlənir)
"""

from __future__ import annotations

import base64
import hashlib
import json
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..errors import ProtocolError
from ..keys import Contact, Identity

PROTO = b"pyencrypt-chat-v1"
PAD_BLOCK = 256
MAX_TEXT = 4000
_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value, size: int | None = None) -> bytes:
    try:
        data = base64.b64decode(str(value).encode("ascii"), validate=True)
    except (ValueError, TypeError) as exc:
        raise ProtocolError("Yararsız base64.") from exc
    if size is not None and len(data) != size:
        raise ProtocolError("Yararsız uzunluq.")
    return data


def pad(data: bytes) -> bytes:
    body = len(data).to_bytes(2, "big") + data
    return body + b"\x00" * (-len(body) % PAD_BLOCK)


def unpad(data: bytes) -> bytes:
    if len(data) < 2:
        raise ProtocolError("Yararsız mesaj.")
    length = int.from_bytes(data[:2], "big")
    if length > len(data) - 2:
        raise ProtocolError("Yararsız mesaj.")
    return data[2:2 + length]


class ChatSession:
    """İki nəfər arasında bir söhbət sessiyası. Hər yeni qoşulmada yenisi yaradılır."""

    def __init__(self, me: Identity, peer: Contact):
        self.me, self.peer = me, peer
        self.my_fp = me.card.fingerprint_bytes()
        self.peer_fp = peer.fingerprint_bytes()
        self.initiator: bool | None = None
        self.established = False
        self.session_code = ""
        self._eph: x25519.X25519PrivateKey | None = None
        self._e_init = b""
        self._th = b""
        self._send_key = self._recv_key = None
        self.send_counter = 0
        self.recv_counter = 0

    # ---------- əl sıxma ----------

    def start(self) -> dict:
        self._eph = x25519.X25519PrivateKey.generate()
        self.initiator = True
        self._e_init = self._eph.public_key().public_bytes(_RAW, _RAW_PUB)
        sig = self.me.sign(PROTO + b"|hs1|" + self.my_fp + self.peer_fp + self._e_init)
        return {"type": "hs1", "eph": _b64(self._e_init), "sig": _b64(sig)}

    def accept(self, hs1: dict) -> dict:
        e_a = _unb64(hs1.get("eph"), 32)
        self._verify(_unb64(hs1.get("sig"), 64), PROTO + b"|hs1|" + self.peer_fp + self.my_fp + e_a)
        if self.peer_fp + e_a in self.me.seen_hs1:
            raise ProtocolError("Təkrarlanmış qoşulma sorğusu rədd edildi (replay qorunması).")
        self.me.seen_hs1.add(self.peer_fp + e_a)
        self._eph = x25519.X25519PrivateKey.generate()
        self.initiator = False
        e_b = self._eph.public_key().public_bytes(_RAW, _RAW_PUB)
        sig = self.me.sign(PROTO + b"|hs2|" + self.peer_fp + self.my_fp + e_a + e_b)
        self._derive(e_a, e_b, peer_eph=e_a)
        return {"type": "hs2", "eph": _b64(e_b), "sig": _b64(sig)}

    def finish(self, hs2: dict) -> None:
        if not self.initiator or self._eph is None or self.established:
            raise ProtocolError("Gözlənilməz hs2.")
        e_b = _unb64(hs2.get("eph"), 32)
        self._verify(_unb64(hs2.get("sig"), 64), PROTO + b"|hs2|" + self.my_fp + self.peer_fp + self._e_init + e_b)
        self._derive(self._e_init, e_b, peer_eph=e_b)

    def _verify(self, sig: bytes, message: bytes):
        try:
            self.peer.ed_public.verify(sig, message)
        except InvalidSignature as exc:
            raise ProtocolError("Əl sıxma imzası yanlışdır: qarşı tərəf saxta ola bilər (MITM?).") from exc

    def _derive(self, e_a: bytes, e_b: bytes, peer_eph: bytes):
        try:
            shared = self._eph.exchange(x25519.X25519PublicKey.from_public_bytes(peer_eph))
        except ValueError as exc:
            raise ProtocolError("Yararsız müvəqqəti açar.") from exc
        init_fp, resp_fp = (self.my_fp, self.peer_fp) if self.initiator else (self.peer_fp, self.my_fp)
        self._th = hashlib.sha256(PROTO + init_fp + resp_fp + e_a + e_b).digest()
        okm = HKDF(hashes.SHA256(), 64, salt=self._th, info=PROTO + b" keys").derive(shared)
        k_i2r, k_r2i = okm[:32], okm[32:]
        self._send_key, self._recv_key = (k_i2r, k_r2i) if self.initiator else (k_r2i, k_i2r)
        self._eph = None  # müvəqqəti gizli açar silinir → forward secrecy
        self.established = True
        code = self._th[:6].hex().upper()
        self.session_code = " ".join(code[i:i + 4] for i in range(0, len(code), 4))

    # ---------- mesajlar ----------

    def _aad(self, counter: int) -> bytes:
        return PROTO + self._th + counter.to_bytes(8, "big")

    @staticmethod
    def _nonce(counter: int) -> bytes:
        return b"\x00" * 4 + counter.to_bytes(8, "big")

    def seal(self, text: str) -> dict:
        if not self.established:
            raise ProtocolError("Sessiya hələ qurulmayıb.")
        if len(text) > MAX_TEXT:
            raise ProtocolError(f"Mesaj çox uzundur (ən çox {MAX_TEXT} simvol).")
        payload = json.dumps({"m": text, "ts": int(time.time())}, ensure_ascii=False).encode("utf-8")
        n = self.send_counter
        ct = AESGCM(self._send_key).encrypt(self._nonce(n), pad(payload), self._aad(n))
        self.send_counter += 1
        return {"type": "msg", "n": n, "c": _b64(ct)}

    def open(self, msg: dict) -> tuple[str, int]:
        if not self.established:
            raise ProtocolError("Sessiya hələ qurulmayıb.")
        n = msg.get("n")
        if not isinstance(n, int) or n != self.recv_counter:
            raise ProtocolError("Təkrarlanmış və ya sırası pozulmuş mesaj rədd edildi (replay qorunması).")
        ct = _unb64(msg.get("c"))
        if len(ct) > (MAX_TEXT * 4 + 512 + 16):
            raise ProtocolError("Mesaj çox böyükdür.")
        try:
            padded = AESGCM(self._recv_key).decrypt(self._nonce(n), ct, self._aad(n))
        except InvalidTag as exc:
            raise ProtocolError("Mesaj yolda dəyişdirilib və ya saxtadır.") from exc
        self.recv_counter += 1
        try:
            data = json.loads(unpad(padded).decode("utf-8"))
            return str(data["m"]), int(data.get("ts", 0))
        except (ValueError, KeyError, TypeError) as exc:
            raise ProtocolError("Mesajın içi yararsızdır.") from exc
