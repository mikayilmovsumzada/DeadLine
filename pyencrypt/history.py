"""
Söhbət keçmişinin fayla saxlanması.

Susmaya görə keçmiş ŞİFRƏLİ saxlanılır (.pye): yalnız sənin açarınla açılır və sənin imzanı daşıyır.
İmza yoxlanılır ki, kimsə sənin açıq kartınla saxta "keçmiş" faylı düzəldib sənə göndərə bilməsin.
Açıq mətn (.txt) variantı da var, amma o faylı kompüterə girən hər kəs oxuya bilər.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .container import decrypt_bytes, encrypt_bytes
from .errors import FormatError, PyEncryptError
from .keys import Identity

FORMAT = "pyencrypt-chat-history-v1"
MAX_FILE = 64 * 1024 * 1024

Message = tuple[bool, str, int]          # (mənimdir, mətn, unix vaxtı)
History = dict[str, list[Message]]      # kontakt adı → mesajlar


def _write_atomic(path: Path, data: bytes):
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def to_json(owner: str, history: History) -> bytes:
    doc = {
        "format": FORMAT,
        "owner": owner,
        "saved": int(time.time()),
        "chats": {name: [{"mine": m, "text": t, "ts": ts} for m, t, ts in msgs]
                  for name, msgs in history.items() if msgs},
    }
    return json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8")


def from_json(data: bytes) -> History:
    try:
        doc = json.loads(data.decode("utf-8"))
        if doc.get("format") != FORMAT:
            raise FormatError("Bu fayl söhbət keçmişi deyil.")
        return {str(name): [(bool(m["mine"]), str(m["text"]), int(m["ts"])) for m in msgs]
                for name, msgs in doc["chats"].items()}
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise FormatError("Söhbət keçmişi faylı zədələnib.") from exc


def save_encrypted(path: Path, identity: Identity, history: History) -> None:
    blob = encrypt_bytes(to_json(identity.name, history), [identity.card], signer=identity)
    _write_atomic(path, blob)


def to_text(owner: str, history: History) -> str:
    lines = [f"PY-Encrypt söhbət keçmişi · {owner} · {time.strftime('%Y-%m-%d %H:%M')}", ""]
    for name, msgs in history.items():
        if not msgs:
            continue
        lines += [f"=== {name} ===", ""]
        for mine, text, ts in msgs:
            who = owner if mine else name
            lines.append(f"[{time.strftime('%Y-%m-%d %H:%M', time.localtime(ts))}] {who}: {text}")
        lines.append("")
    return "\n".join(lines)


def save_text(path: Path, owner: str, history: History) -> None:
    _write_atomic(path, to_text(owner, history).encode("utf-8"))


def load(path: Path, identity: Identity) -> History:
    path = Path(path)
    if path.stat().st_size > MAX_FILE:
        raise FormatError("Fayl çox böyükdür.")
    data, result = decrypt_bytes(path.read_bytes(), identity)
    if not result.signed or result.signer_key != identity.card.ed_raw():
        raise PyEncryptError("Bu keçmiş faylı sənin tərəfindən imzalanmayıb, etibarlı deyil.")
    return from_json(data)


def merge(current: History, loaded: History) -> int:
    """Yüklənmiş mesajları mövcudlara qatır (təkrarsız, vaxta görə sıralı). Əlavə olunanların sayını qaytarır."""
    added = 0
    for name, msgs in loaded.items():
        existing = current.setdefault(name, [])
        seen = set(existing)
        new = [m for m in msgs if m not in seen]
        added += len(new)
        existing.extend(new)
        existing.sort(key=lambda m: m[2])
    return added
