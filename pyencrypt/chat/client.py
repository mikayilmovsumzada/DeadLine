"""
Chat klienti: rele serverə qoşulur, kontaktlarla şifrəli sessiya qurur, mesaj göndərir/qəbul edir.

Hadisələr (on_event-ə dict kimi ötürülür):
    status    {"text", "state"}                      qoşulma vəziyyəti: online | reconnecting | offline
    presence  {"contact", "online"}                  kontakt onlayn/oflayn
    session   {"contact", "code"}                    şifrəli sessiya quruldu
    wire      {"contact", "direction", "data"}       şəbəkədən keçən xam (şifrəli) məlumat
    message   {"contact", "text", "ts", "mine"}      deşifrə olunmuş mesaj
    error     {"text", "contact"?}
"""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
from collections import defaultdict
from typing import Callable
from urllib.parse import urlsplit

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI

from ..errors import ProtocolError
from ..keys import Contact, ContactBook, Identity
from .protocol import ChatSession
from .relay import MAX_FRAME, relay_message


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
PING = '{"type":"ping"}'  # deadline serveri bu dəqiq mətnə özü {"type":"pong"} cavabı verir
PING_EVERY = 20
BACKOFF = (1, 2, 4, 8, 15, 30)


def check_relay_url(url: str) -> str:
    """Yalnız wss:// (TLS) qəbul olunur; şifrəsiz ws:// yalnız bu kompüter (localhost) üçündür."""
    url = url.strip()
    parts = urlsplit(url)
    if parts.scheme not in ("ws", "wss") or not parts.hostname:
        raise ProtocolError("Server ünvanı wss://... formatında olmalıdır.")
    if parts.scheme == "ws" and parts.hostname not in LOCAL_HOSTS:
        raise ProtocolError("İnternet üzərində yalnız wss:// (TLS) ilə qoşulmaq olar. ws:// yalnız localhost üçündür.")
    return url


def relay_host(url: str) -> str:
    """Ünvanın host[:port] hissəsi (standart port yazılmır), brauzerdəki new URL(url).host kimi."""
    parts = urlsplit(url.strip())
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    elif not host.isascii():
        host = host.encode("idna").decode()
    default = 443 if parts.scheme == "wss" else 80
    return host if parts.port in (None, default) else f"{host}:{parts.port}"


class ChatClient:
    def __init__(self, identity: Identity, contacts: ContactBook, url: str, on_event: Callable[[dict], None],
                 reconnect: bool = False):
        self.identity, self.contacts, self.url, self._emit = identity, contacts, url, on_event
        self.reconnect = reconnect  # bağlantı kəsiləndə özü yenidən qoşulsun (GUI üçün)
        self._stopping = False
        self._wake: asyncio.Event | None = None
        self._task: asyncio.Task | None = None
        self.my_id = identity.card.relay_id
        self.ws = None
        self.connected = asyncio.Event()
        self.sessions: dict[str, ChatSession] = {}
        self.online: set[str] = set()
        self.outbox: dict[str, list[str]] = defaultdict(list)

    def emit(self, kind: str, **data):
        try:
            self._emit({"kind": kind, **data})
        except Exception:  # GUI xətası şəbəkə dövrünü dayandırmasın
            pass

    # ---------- qoşulma ----------

    async def run(self):
        """Qoşulur; reconnect=True olduqda bağlantı kəsiləndə close() çağırılana qədər yenidən qoşulur."""
        self._task = asyncio.current_task()
        self._wake = asyncio.Event()
        attempt = 0
        try:
            while not self._stopping:
                result = await self._run_once()
                if self._stopping or not self.reconnect or result == "fatal":
                    break
                attempt = 0 if result == "ok" else attempt + 1
                delay = BACKOFF[min(attempt, len(BACKOFF) - 1)]
                self.emit("status", text=f"Yenidən qoşulur… ({delay} san.)", state="reconnecting")
                try:
                    await asyncio.wait_for(self._wake.wait(), delay)
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            pass  # qoşulma zamanı "Ayrıl" basıldı
        finally:
            self.emit("status", text="Bağlantı kəsildi", state="offline")

    async def _run_once(self) -> str:
        """Bir bağlantı. Nəticə: ok (giriş olmuşdu), failed (qoşulmaq olmadı), fatal (təkrar cəhd mənasızdır)."""
        authed = False
        pinger = None
        try:
            check_relay_url(self.url)
            async with connect(self.url, max_size=MAX_FRAME, open_timeout=10, proxy=None) as ws:
                self.ws = ws
                await self._authenticate(ws)
                authed = True
                self.connected.set()
                self.emit("status", text=f"Qoşuldu: {self.url}", state="online")
                await self.watch()
                pinger = asyncio.create_task(self._pinger(ws))
                async for raw in ws:
                    try:
                        await self._handle(json.loads(raw))
                    except (ValueError, TypeError, KeyError):
                        continue
        except (OSError, InvalidURI, InvalidHandshake, asyncio.TimeoutError) as exc:
            self.emit("error", text=f"Serverə qoşulmaq olmadı: {exc}")
        except ConnectionClosed:
            pass
        except ProtocolError as exc:
            self.emit("error", text=str(exc))
            return "fatal"
        finally:
            if pinger is not None:
                pinger.cancel()
            self.ws = None
            self.connected.clear()
            self.sessions.clear()  # açarlar yaddaşdan silinir
            self.online.clear()
            self.outbox.clear()
        return "ok" if authed else "failed"

    async def _pinger(self, ws):
        """Ürək döyüntüsü: server donmuş bağlantını ayırd edə bilsin."""
        while True:
            await asyncio.sleep(PING_EVERY)
            try:
                await ws.send(PING)
            except ConnectionClosed:
                return

    async def _authenticate(self, ws):
        challenge = json.loads(await asyncio.wait_for(ws.recv(), 10))
        if challenge.get("type") != "challenge":
            raise ProtocolError("Server gözlənilməz cavab verdi.")
        nonce = base64.b64decode(challenge["nonce"], validate=True)
        sig = self.identity.sign(relay_message(relay_host(self.url), nonce))
        await ws.send(json.dumps({"type": "auth", "card": self.identity.card.to_dict(),
                                  "sig": base64.b64encode(sig).decode()}))
        reply = json.loads(await asyncio.wait_for(ws.recv(), 10))
        if reply.get("type") != "welcome" or reply.get("id") != self.my_id:
            raise ProtocolError("Server kimliyi təsdiqləmədi.")

    async def watch(self):
        if self.ws is not None:
            ids = [c.relay_id for c in self.contacts.all()]
            await self.ws.send(json.dumps({"type": "watch", "ids": ids}))

    async def close(self):
        self._stopping = True
        if self._wake is not None:
            self._wake.set()
        if self.ws is not None:
            await self.ws.close()
        elif self._task is not None and self._task is not asyncio.current_task() and not self._task.done():
            self._task.cancel()  # hələ qoşulur: gözləmədən dayandır

    # ---------- göndərmə ----------

    async def _send(self, contact: Contact, data: dict):
        if self.ws is None:
            raise ProtocolError("Serverə qoşulu deyilsən.")
        await self.ws.send(json.dumps({"type": "send", "to": contact.relay_id, "data": data}))
        self.emit("wire", contact=contact.name, direction="out", data=data)

    async def _start_session(self, contact: Contact):
        session = ChatSession(self.identity, contact)
        self.sessions[contact.relay_id] = session
        await self._send(contact, session.start())

    async def send_text(self, contact: Contact, text: str):
        text = text.strip()
        if not text:
            return
        if self.ws is None:
            self.emit("error", text="Serverə qoşulu deyilsən.", contact=contact.name)
            return
        if contact.relay_id not in self.online:
            self.emit("error", text=f"{contact.name} hazırda oflayndır, mesaj göndərilmədi.", contact=contact.name)
            return
        session = self.sessions.get(contact.relay_id)
        if session is None or not session.established:
            self.outbox[contact.relay_id].append(text)
            if session is None:
                await self._start_session(contact)
            return
        try:
            data = session.seal(text)
        except ProtocolError as exc:
            self.emit("error", text=str(exc), contact=contact.name)
            return
        await self._send(contact, data)
        self.emit("message", contact=contact.name, text=text, ts=int(time.time()), mine=True)

    async def _flush(self, contact: Contact):
        for text in self.outbox.pop(contact.relay_id, []):
            await self.send_text(contact, text)

    # ---------- qəbul ----------

    async def _handle(self, msg: dict):
        kind = msg.get("type")
        if kind == "presence":
            await self._on_presence(msg["id"], bool(msg["online"]))
        elif kind == "deliver":
            await self._on_deliver(msg["from"], msg["data"])
        elif kind == "error":
            if msg.get("code") == "offline":
                contact = self.contacts.find_by_relay_id(msg.get("to", ""))
                if contact:
                    self.online.discard(contact.relay_id)
                    self.emit("presence", contact=contact.name, online=False)
            elif msg.get("code") == "rate_limited":
                self.emit("error", text="Çox tez-tez mesaj göndərilir, bir az gözlə.")

    async def _on_presence(self, cid: str, online: bool):
        contact = self.contacts.find_by_relay_id(cid)
        if contact is None:
            return
        if online:
            self.online.add(cid)
            self.emit("presence", contact=contact.name, online=True)
            session = self.sessions.get(cid)
            if (session is None or not session.established) and self.my_id < cid:
                await self._start_session(contact)  # ziddiyyət olmasın: kiçik id başlayır
        else:
            self.online.discard(cid)
            self.sessions.pop(cid, None)
            self.outbox.pop(cid, None)
            self.emit("presence", contact=contact.name, online=False)

    async def _on_deliver(self, cid: str, data: dict):
        contact = self.contacts.find_by_relay_id(cid)
        if contact is None:
            self.emit("error", text="Naməlum göndərəndən mesaj gəldi və rədd edildi.")
            return
        self.emit("wire", contact=contact.name, direction="in", data=data)
        kind = data.get("type")
        try:
            if kind == "hs1":
                current = self.sessions.get(cid)
                if current and current.initiator and not current.established and self.my_id < cid:
                    return  # hər iki tərəf eyni anda başlayıb: bizim hs1 qalib gəlir
                session = ChatSession(self.identity, contact)
                reply = session.accept(data)
                self.sessions[cid] = session
                await self._send(contact, reply)
                self._established(contact, session)
                await self._flush(contact)
            elif kind == "hs2":
                session = self.sessions.get(cid)
                if session is None:
                    return
                session.finish(data)
                self._established(contact, session)
                await self._flush(contact)
            elif kind == "msg":
                session = self.sessions.get(cid)
                if session is None or not session.established:
                    raise ProtocolError("Sessiyasız mesaj gəldi və rədd edildi.")
                text, ts = session.open(data)
                self.emit("message", contact=contact.name, text=text, ts=ts, mine=False)
        except ProtocolError as exc:
            self.emit("error", text=str(exc), contact=contact.name)

    def _established(self, contact: Contact, session: ChatSession):
        self.emit("session", contact=contact.name, code=session.session_code,
                  verified=self.contacts.is_verified(contact))


class ThreadedChatClient:
    """GUI üçün: asyncio dövrünü ayrıca thread-də işlədir."""

    def __init__(self, identity: Identity, contacts: ContactBook, url: str, on_event: Callable[[dict], None],
                 reconnect: bool = False):
        self.client = ChatClient(identity, contacts, url, on_event, reconnect=reconnect)
        self.loop: asyncio.AbstractEventLoop | None = None
        self.thread = threading.Thread(target=self._run, daemon=True)
        self._ready = threading.Event()

    def _run(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self._ready.set()
        try:
            self.loop.run_until_complete(self.client.run())
        finally:
            self.loop.close()

    def start(self):
        self.thread.start()
        self._ready.wait(5)

    def _call(self, coro):
        if self.loop is not None and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(coro, self.loop)
        else:
            coro.close()

    def send_text(self, contact: Contact, text: str):
        self._call(self.client.send_text(contact, text))

    def refresh_contacts(self):
        self._call(self.client.watch())

    def stop(self):
        self._call(self.client.close())

    @property
    def alive(self) -> bool:
        return self.thread.is_alive()
