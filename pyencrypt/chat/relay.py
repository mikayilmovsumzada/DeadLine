"""
Rele server: iki klienti birləşdirir və şifrəli mesajları ötürür.

Server mesajların içini OXUYA BİLMİR (uçdan-uca şifrələmə). O, yalnız bunları görür:
kim qoşulub, kim kimə nə vaxt və təxminən hansı ölçüdə yazır (metadata).
Server mesajların məzmununu loga yazmır və saxlamır.

Qorunmalar:
  - Qoşulanda klient serverin təsadüfi "challenge"-ini Ed25519 açarı ilə imzalayır:
    heç kim başqasının adından qoşulub onun mesajlarını ala bilmir.
  - Qarşılıqlı kontakt qaydası: A ilə B bir-birini kontakt kimi əlavə etməyibsə (hər ikisi
    bir-birini "watch" etmirsə), bir-birinin onlayn olduğunu görmür və mesaj göndərə bilmir.
    Yad adam səni spam edə və ya onlayn olub-olmadığını izləyə bilmir.
  - Ölçü, sürət və qoşulma sayı limitləri.

Bu protokolun eynisi Cloudflare Worker-də də var: deadline/src/relay.ts.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import ssl
import time
from collections import defaultdict

from cryptography.exceptions import InvalidSignature
from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from ..errors import FormatError
from ..keys import Contact

RELAY_CONTEXT = b"pyencrypt-relay-v2|"          # imza serverin ünvanını da əhatə edir
RELAY_CONTEXT_V1 = b"pyencrypt-relay-v1|"       # köhnə klientlər (v2.0.2 və əvvəl)
MAX_FRAME = 64 * 1024
AUTH_TIMEOUT = 10
RATE_LIMIT = 30          # 10 saniyədə ən çox bu qədər mesaj
RATE_WINDOW = 10
MAX_WATCH = 200
MAX_CLIENTS = 1000
MAX_PER_IP = 8
ALLOWED_DATA = {"hs1", "hs2", "msg"}


def relay_message(host: str, nonce: bytes) -> bytes:
    """Girişdə imzalanan mətn: başqa serverin challenge-i üçün verilən imza burada keçmir."""
    return RELAY_CONTEXT + host.lower().encode() + b"|" + nonce


def _log(text: str):
    print(f"[relay {time.strftime('%H:%M:%S')}] {text}", flush=True)


class Relay:
    def __init__(self, verbose: bool = True, max_clients: int = MAX_CLIENTS, max_per_ip: int = MAX_PER_IP,
                 public_host: str | None = None):
        self.public_host = public_host  # klientlərin yazdığı ünvan (məs. chat.example.com:8765)
        self.clients: dict[str, ServerConnection] = {}
        self.watching: dict[str, set[str]] = {}            # id → izlədiyi (kontakt) id-lər
        self.per_ip: dict[str, int] = defaultdict(int)
        self.connections = 0
        self.verbose = verbose
        self.max_clients, self.max_per_ip = max_clients, max_per_ip

    def log(self, text: str):
        if self.verbose:
            _log(text)

    def mutual(self, a: str, b: str) -> bool:
        return b in self.watching.get(a, ()) and a in self.watching.get(b, ())

    async def _send(self, ws: ServerConnection, obj: dict):
        try:
            await ws.send(json.dumps(obj))
        except ConnectionClosed:
            pass

    async def _presence(self, to: str, about: str, online: bool):
        ws = self.clients.get(to)
        if ws is not None:
            await self._send(ws, {"type": "presence", "id": about, "online": online})

    async def _authenticate(self, ws: ServerConnection) -> str | None:
        nonce = os.urandom(32)
        await ws.send(json.dumps({"type": "challenge", "nonce": base64.b64encode(nonce).decode()}))
        try:
            msg = json.loads(await asyncio.wait_for(ws.recv(), AUTH_TIMEOUT))
            card = Contact.from_dict(msg["card"])
            sig = base64.b64decode(msg["sig"], validate=True)
            # public_host verilməyibsə Host başlığına baxılır (onu vasitəçi saxtalaşdıra bilər)
            host = self.public_host or ws.request.headers.get("Host", "")
            try:
                card.ed_public.verify(sig, relay_message(host, nonce))
            except InvalidSignature:
                card.ed_public.verify(sig, RELAY_CONTEXT_V1 + nonce)
        except (asyncio.TimeoutError, ValueError, KeyError, TypeError, FormatError, InvalidSignature,
                ConnectionClosed):
            await self._send(ws, {"type": "error", "code": "auth_failed"})
            return None
        return card.relay_id

    async def _on_watch(self, cid: str, ids: list):
        targets = {i for i in ids[:MAX_WATCH] if isinstance(i, str) and len(i) == 64 and i != cid}
        old = self.watching.get(cid, set())
        self.watching[cid] = targets
        for t in targets - old:          # yeni əlavə olunan kontakt: qarşılıqlıdırsa, bir-birinə xəbər ver
            if self.mutual(cid, t) and t in self.clients:
                await self._presence(cid, t, True)
                await self._presence(t, cid, True)
        for t in old - targets:          # silinən kontakt: daha onlayn görünməsin
            if t in self.clients and cid in self.watching.get(t, ()):
                await self._presence(cid, t, False)
                await self._presence(t, cid, False)

    async def handler(self, ws: ServerConnection):
        ip = (ws.remote_address or ("?",))[0]
        if self.connections >= self.max_clients or self.per_ip[ip] >= self.max_per_ip:
            await ws.close(1013, "server busy")
            return
        self.connections += 1
        self.per_ip[ip] += 1
        try:
            await self._serve(ws)
        finally:
            self.connections -= 1
            self.per_ip[ip] -= 1
            if self.per_ip[ip] <= 0:
                del self.per_ip[ip]

    async def _serve(self, ws: ServerConnection):
        cid = await self._authenticate(ws)
        if cid is None:
            await ws.close(4001, "auth failed")
            return
        old = self.clients.get(cid)
        if old is not None:
            # Köhnə bağlantı (məs. donmuş telefon) dərhal əvəz olunur; onun bağlanmasını gözləmirik,
            # əks halda yeni giriş klientin gözləmə müddətini keçə bilər.
            await self._drop(cid, old)
            asyncio.create_task(old.close(4000, "replaced by new connection"))
        self.clients[cid] = ws
        self.watching[cid] = set()
        self.log(f"qoşuldu {cid[:8]}… | aktiv: {len(self.clients)}")
        await self._send(ws, {"type": "welcome", "id": cid})
        stamps: list[float] = []
        try:
            async for raw in ws:
                now = time.monotonic()
                stamps = [t for t in stamps if now - t < RATE_WINDOW] + [now]
                if len(stamps) > RATE_LIMIT:
                    await self._send(ws, {"type": "error", "code": "rate_limited"})
                    continue
                try:
                    msg = json.loads(raw)
                    kind = msg["type"]
                except (ValueError, KeyError, TypeError):
                    await self._send(ws, {"type": "error", "code": "bad_request"})
                    continue
                if kind == "ping":
                    await self._send(ws, {"type": "pong"})
                elif kind == "watch" and isinstance(msg.get("ids"), list):
                    await self._on_watch(cid, msg["ids"])
                elif kind == "send":
                    to, data = msg.get("to"), msg.get("data")
                    if not (isinstance(to, str) and isinstance(data, dict) and data.get("type") in ALLOWED_DATA):
                        await self._send(ws, {"type": "error", "code": "bad_request"})
                        continue
                    target = self.clients.get(to)
                    if target is None or not self.mutual(cid, to):
                        # Qarşılıqlı kontakt deyilsə də "offline" deyirik: kiminsə onlayn olduğu bilinməsin
                        await self._send(ws, {"type": "error", "code": "offline", "to": to})
                        continue
                    await self._send(target, {"type": "deliver", "from": cid, "data": data})
                else:
                    await self._send(ws, {"type": "error", "code": "bad_request"})
        except ConnectionClosed:
            pass
        finally:
            await self._drop(cid, ws)

    async def _drop(self, cid: str, ws: ServerConnection):
        """Bağlantını cədvəldən çıxarır və qarşılıqlı kontaktlara "oflayn" deyir (yalnız cari bağlantıdırsa)."""
        if self.clients.get(cid) is not ws:
            return
        peers = [t for t in self.watching.get(cid, ()) if self.mutual(cid, t)]
        del self.clients[cid]
        self.watching.pop(cid, None)
        self.log(f"ayrıldı {cid[:8]}… | aktiv: {len(self.clients)}")
        for t in peers:
            await self._presence(t, cid, False)


async def serve_relay(host: str, port: int, ssl_context: ssl.SSLContext | None = None, verbose: bool = True,
                      **limits):
    relay = Relay(verbose=verbose, **limits)
    return await serve(relay.handler, host, port, ssl=ssl_context, max_size=MAX_FRAME, max_queue=32,
                       ping_interval=20, ping_timeout=20)


def run_relay(host: str = "127.0.0.1", port: int = 8765, cert: str | None = None, key: str | None = None,
              public_host: str | None = None):
    context = None
    if cert and key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
    scheme = "wss" if context else "ws"

    async def main():
        server = await serve_relay(host, port, context, public_host=public_host)
        _log(f"işləyir: {scheme}://{host}:{port}")
        if not context:
            _log("Diqqət: TLS yoxdur (ws://). Klientlər ws:// ilə yalnız bu kompüterə (localhost) qoşulur. "
                 "Şəbəkə üzərində --cert/--key ilə wss:// istifadə et.")
        await server.serve_forever()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        _log("dayandırıldı")
