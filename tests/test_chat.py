import asyncio
import json

import pytest

from pyencrypt.chat.client import ChatClient, relay_host
from pyencrypt.chat.protocol import PAD_BLOCK, ChatSession, pad, unpad
from pyencrypt.chat.relay import relay_message, serve_relay
from pyencrypt.errors import ProtocolError
from pyencrypt.keys import ContactBook, Identity


@pytest.fixture(scope="module")
def ids():
    return Identity.generate("Alice"), Identity.generate("Bob"), Identity.generate("Mallory")


def handshake(a, b):
    sa, sb = ChatSession(a, b.card), ChatSession(b, a.card)
    sa.finish(sb.accept(sa.start()))
    return sa, sb


def test_handshake_and_messages(ids):
    a, b, _ = ids
    sa, sb = handshake(a, b)
    assert sa.established and sb.established and sa.session_code == sb.session_code
    for i in range(5):
        assert sb.open(sa.seal(f"salam {i} ə"))[0] == f"salam {i} ə"
        assert sa.open(sb.seal(f"cavab {i}"))[0] == f"cavab {i}"


def test_padding_hides_length(ids):
    a, b, _ = ids
    sa, _ = handshake(a, b)
    short, longer = sa.seal("a"), sa.seal("a" * 150)
    assert len(short["c"]) == len(longer["c"])
    assert len(pad(b"x")) % PAD_BLOCK == 0 and unpad(pad(b"hello")) == b"hello"


def test_replay_and_reorder_rejected(ids):
    a, b, _ = ids
    sa, sb = handshake(a, b)
    m0, m1 = sa.seal("bir"), sa.seal("iki")
    with pytest.raises(ProtocolError):
        sb.open(m1)  # sıra pozulub
    sb.open(m0)
    with pytest.raises(ProtocolError):
        sb.open(m0)  # təkrar (replay)
    assert sb.open(m1)[0] == "iki"


def test_tampered_message_rejected(ids):
    a, b, _ = ids
    sa, sb = handshake(a, b)
    msg = sa.seal("100 AZN")
    raw = bytearray(__import__("base64").b64decode(msg["c"]))
    raw[3] ^= 1
    msg["c"] = __import__("base64").b64encode(bytes(raw)).decode()
    with pytest.raises(ProtocolError):
        sb.open(msg)


def test_mitm_is_detected(ids):
    """Mallory Bob-un yerinə cavab verir: Alice Bob-un HƏQİQİ açarını gözləyir, imza tutmur."""
    a, b, m = ids
    sa = ChatSession(a, b.card)
    hs1 = sa.start()
    fake_bob = ChatSession(m, a.card)
    with pytest.raises(ProtocolError):
        fake_bob.accept(hs1)  # hs1 Mallory üçün imzalanmayıb (barmaq izləri fərqlidir)
    forged_hs2 = ChatSession(m, a.card).accept(ChatSession(a, m.card).start())  # Mallory-nin öz imzalı cavabı
    with pytest.raises(ProtocolError):
        sa.finish(forged_hs2)
    assert not sa.established


def test_directions_use_different_keys(ids):
    a, b, _ = ids
    sa, sb = handshake(a, b)
    msg = sa.seal("echo")
    with pytest.raises(ProtocolError):
        sa.open(msg)  # öz mesajını geri "əks etdirmək" (reflection) işləmir


def test_forward_secrecy_ephemeral_deleted(ids):
    a, b, _ = ids
    sa, sb = handshake(a, b)
    assert sa._eph is None and sb._eph is None
    sa2, sb2 = handshake(a, b)
    assert sa2._send_key != sa._send_key  # hər sessiyanın açarları fərqlidir


# ---------- rele server ilə inteqrasiya ----------

async def _wait(pred, timeout=10):
    end = asyncio.get_running_loop().time() + timeout
    while not pred():
        if asyncio.get_running_loop().time() > end:
            raise TimeoutError
        await asyncio.sleep(0.02)


def test_end_to_end_over_relay(tmp_path, ids):
    a, b, _ = ids
    book_a, book_b = ContactBook(tmp_path / "a"), ContactBook(tmp_path / "b")
    book_a.add(b.card, verified=True)
    book_b.add(a.card, verified=True)

    async def scenario():
        server = await serve_relay("127.0.0.1", 0, verbose=False)
        port = server.sockets[0].getsockname()[1]
        url = f"ws://127.0.0.1:{port}"
        ev_a, ev_b, wire = [], [], []

        def on_a(e):
            ev_a.append(e)
            if e["kind"] == "wire":
                wire.append(json.dumps(e["data"]))

        ca, cb = ChatClient(a, book_a, url, on_a), ChatClient(b, book_b, url, ev_b.append)
        ta, tb = asyncio.create_task(ca.run()), asyncio.create_task(cb.run())
        await _wait(lambda: any(e["kind"] == "session" for e in ev_a) and any(e["kind"] == "session" for e in ev_b))
        await ca.send_text(b.card, "Salam Bob, bu gizlidir")
        await _wait(lambda: any(e["kind"] == "message" and not e["mine"] for e in ev_b))
        await cb.send_text(a.card, "Salam Alice")
        await _wait(lambda: any(e["kind"] == "message" and not e["mine"] for e in ev_a))
        await ca.close()
        await cb.close()
        await asyncio.gather(ta, tb)
        server.close()
        await server.wait_closed()
        return ev_a, ev_b, wire

    ev_a, ev_b, wire = asyncio.run(scenario())
    got_b = [e["text"] for e in ev_b if e["kind"] == "message" and not e["mine"]]
    got_a = [e["text"] for e in ev_a if e["kind"] == "message" and not e["mine"]]
    assert got_b == ["Salam Bob, bu gizlidir"] and got_a == ["Salam Alice"]
    assert all("gizlidir" not in w and "Salam" not in w for w in wire)  # şəbəkədə açıq mətn yoxdur
    codes = {e["code"] for e in ev_a + ev_b if e["kind"] == "session"}
    assert len(codes) == 1


def test_relay_rejects_impersonation(ids):
    a, _, m = ids

    async def scenario():
        import base64
        from websockets.asyncio.client import connect
        server = await serve_relay("127.0.0.1", 0, verbose=False)
        port = server.sockets[0].getsockname()[1]
        async with connect(f"ws://127.0.0.1:{port}", proxy=None) as ws:
            challenge = json.loads(await ws.recv())
            nonce = base64.b64decode(challenge["nonce"])
            sig = m.sign(b"pyencrypt-relay-v1|" + nonce)  # Mallory Alice-in kartı ilə qoşulmaq istəyir
            await ws.send(json.dumps({"type": "auth", "card": a.card.to_dict(), "sig": base64.b64encode(sig).decode()}))
            reply = json.loads(await ws.recv())
        server.close()
        await server.wait_closed()
        return reply

    assert asyncio.run(scenario())["code"] == "auth_failed"


# ---------- gücləndirmə: qarşılıqlı kontakt, limitlər, wss ----------

async def _raw_client(url, ident):
    import base64
    from websockets.asyncio.client import connect
    ws = await connect(url, proxy=None)
    challenge = json.loads(await ws.recv())
    sig = ident.sign(b"pyencrypt-relay-v1|" + base64.b64decode(challenge["nonce"]))
    await ws.send(json.dumps({"type": "auth", "card": ident.card.to_dict(), "sig": base64.b64encode(sig).decode()}))
    assert json.loads(await ws.recv())["type"] == "welcome"
    return ws


async def _recv(ws, timeout=1.0):
    try:
        return json.loads(await asyncio.wait_for(ws.recv(), timeout))
    except asyncio.TimeoutError:
        return None


def test_stranger_cannot_message_or_see_presence(ids):
    a, b, m = ids

    async def scenario():
        server = await serve_relay("127.0.0.1", 0, verbose=False)
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        wa, wm = await _raw_client(url, a), await _raw_client(url, m)
        await wa.send(json.dumps({"type": "watch", "ids": [b.card.relay_id]}))   # Alice yalnız Bob-u tanıyır
        await wm.send(json.dumps({"type": "watch", "ids": [a.card.relay_id]}))   # Mallory Alice-i izləmək istəyir
        presence_to_m = await _recv(wm)
        await wm.send(json.dumps({"type": "send", "to": a.card.relay_id, "data": {"type": "hs1", "eph": "x", "sig": "y"}}))
        reply_to_m = await _recv(wm)
        got_a = await _recv(wa, 0.5)
        # Bob qoşulub Alice-i əlavə edir: indi qarşılıqlıdır
        wb = await _raw_client(url, b)
        await wb.send(json.dumps({"type": "watch", "ids": [a.card.relay_id]}))
        pa, pb = await _recv(wa), await _recv(wb)
        for w in (wa, wm, wb):
            await w.close()
        server.close()
        await server.wait_closed()
        return presence_to_m, reply_to_m, got_a, pa, pb

    presence_to_m, reply_to_m, got_a, pa, pb = asyncio.run(scenario())
    assert presence_to_m is None                       # Mallory Alice-in onlayn olduğunu öyrənmir
    assert reply_to_m == {"type": "error", "code": "offline", "to": a.card.relay_id}
    assert got_a is None                               # Alice-ə heç nə çatmır
    assert pa == {"type": "presence", "id": b.card.relay_id, "online": True}
    assert pb == {"type": "presence", "id": a.card.relay_id, "online": True}


def test_per_ip_connection_limit(ids):
    a, _, _ = ids

    async def scenario():
        from websockets.asyncio.client import connect
        server = await serve_relay("127.0.0.1", 0, verbose=False, max_per_ip=2)
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        socks = [await connect(url, proxy=None) for _ in range(3)]
        first = [json.loads(await s.recv())["type"] for s in socks[:2]]
        try:
            await asyncio.wait_for(socks[2].recv(), 2)
            third = "open"
        except Exception:
            third = "closed"
        for s in socks:
            await s.close()
        server.close()
        await server.wait_closed()
        return first, third

    first, third = asyncio.run(scenario())
    assert first == ["challenge", "challenge"] and third == "closed"


def test_relay_url_policy():
    from pyencrypt.chat.client import check_relay_url
    assert check_relay_url("wss://deadline.example.workers.dev/ws")
    assert check_relay_url("ws://127.0.0.1:8765")
    for bad in ("ws://deadline.example.workers.dev/ws", "http://x", "deadline", "ws://192.168.1.5:8765"):
        with pytest.raises(ProtocolError):
            check_relay_url(bad)


# ---------- bağlantının dayanıqlığı ----------

def test_frozen_old_connection_does_not_block_new_login(ids):
    """Donmuş köhnə bağlantı (məs. arxa plandakı telefon) yeni girişi gecikdirməməlidir."""
    a, b, _ = ids

    async def scenario():
        server = await serve_relay("127.0.0.1", 0, verbose=False)
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        wa = await _raw_client(url, a)
        await wa.send(json.dumps({"type": "watch", "ids": [b.card.relay_id]}))
        frozen = await _raw_client(url, b)
        await frozen.send(json.dumps({"type": "watch", "ids": [a.card.relay_id]}))
        assert (await _recv(wa))["online"] is True
        frozen.transport.pause_reading()  # close kadrına cavab vermir
        t0 = asyncio.get_running_loop().time()
        fresh = await _raw_client(url, b)
        login_s = asyncio.get_running_loop().time() - t0
        await fresh.send(json.dumps({"type": "watch", "ids": [a.card.relay_id]}))
        seen = [await _recv(wa), await _recv(wa)]
        await fresh.send(json.dumps({"type": "send", "to": a.card.relay_id, "data": {"type": "msg", "n": 0, "c": "AA=="}}))
        got = await _recv(wa)
        assert (await _recv(fresh))["type"] == "presence"  # yeni bağlantı Alice-i onlayn görür
        await fresh.send('{"type":"ping"}')
        pong = await _recv(fresh)
        for w in (wa, fresh):
            await w.close()
        frozen.transport.abort()
        server.close()
        await server.wait_closed()
        return login_s, seen, got, pong

    login_s, seen, got, pong = asyncio.run(scenario())
    assert login_s < 2
    assert [m["online"] for m in seen] == [False, True]   # köhnə getdi, yenisi gəldi: son vəziyyət onlayn
    assert got["type"] == "deliver" and got["from"] == b.card.relay_id
    assert pong == {"type": "pong"}


def test_client_reconnects_after_drop(tmp_path, ids):
    a, b, _ = ids
    book_a, book_b = ContactBook(tmp_path / "a"), ContactBook(tmp_path / "b")
    book_a.add(b.card, verified=True)
    book_b.add(a.card, verified=True)

    async def scenario():
        server = await serve_relay("127.0.0.1", 0, verbose=False)
        port = server.sockets[0].getsockname()[1]
        url = f"ws://127.0.0.1:{port}"
        ev_a, ev_b = [], []
        ca = ChatClient(a, book_a, url, ev_a.append, reconnect=True)
        cb = ChatClient(b, book_b, url, ev_b.append, reconnect=True)
        ta, tb = asyncio.create_task(ca.run()), asyncio.create_task(cb.run())
        await _wait(lambda: sum(e["kind"] == "session" for e in ev_b) == 1)
        await ca.ws.close()  # Alice-in bağlantısı "kəsilir" (server tərəfi bağlanma kimi)
        await _wait(lambda: sum(e["kind"] == "session" for e in ev_b) == 2, timeout=15)
        await _wait(lambda: ca.connected.is_set())
        await ca.send_text(b.card, "yenidən buradayam")
        await _wait(lambda: any(e["kind"] == "message" and not e["mine"] for e in ev_b))
        await ca.close()
        await cb.close()
        await asyncio.wait_for(asyncio.gather(ta, tb), 5)
        server.close()
        await server.wait_closed()
        return ev_a, ev_b

    ev_a, ev_b = asyncio.run(scenario())
    states = [e.get("state") for e in ev_a if e["kind"] == "status"]
    assert states[:3] == ["online", "reconnecting", "online"] and states[-1] == "offline"
    assert [e["text"] for e in ev_b if e["kind"] == "message"] == ["yenidən buradayam"]


def test_client_stop_while_connecting_is_immediate(tmp_path, ids):
    """Server cavab vermirsə, 'Ayrıl' 10 saniyəlik gözləməni gözləmədən dayandırır."""
    a, _, _ = ids

    async def scenario():
        silent = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)  # TCP qəbul edir, cavab vermir
        url = f"ws://127.0.0.1:{silent.sockets[0].getsockname()[1]}"
        events = []
        c = ChatClient(a, ContactBook(tmp_path / "a"), url, events.append, reconnect=True)
        task = asyncio.create_task(c.run())
        await asyncio.sleep(0.5)
        t0 = asyncio.get_running_loop().time()
        await c.close()
        await asyncio.wait_for(task, 3)
        took = asyncio.get_running_loop().time() - t0
        silent.close()
        return took, events

    took, events = asyncio.run(scenario())
    assert took < 1
    assert events[-1] == {"kind": "status", "text": "Bağlantı kəsildi", "state": "offline"}


def test_replayed_hs1_rejected(ids):
    a, b, _ = ids
    hs1 = ChatSession(a, b.card).start()
    ChatSession(b, a.card).accept(hs1)
    with pytest.raises(ProtocolError):
        ChatSession(b, a.card).accept(hs1)


def test_relay_login_bound_to_server_address(ids):
    """Başqa serverin adı ilə imzalanmış giriş rədd edilir; öz ünvanı ilə imzalanan keçir."""
    a, _, _ = ids

    async def login(url, host):
        import base64
        from websockets.asyncio.client import connect
        async with connect(url, proxy=None) as ws:
            nonce = base64.b64decode(json.loads(await ws.recv())["nonce"])
            sig = a.sign(relay_message(host, nonce))
            await ws.send(json.dumps({"type": "auth", "card": a.card.to_dict(), "sig": base64.b64encode(sig).decode()}))
            return json.loads(await ws.recv())["type"]

    async def scenario():
        server = await serve_relay("127.0.0.1", 0, verbose=False)
        port = server.sockets[0].getsockname()[1]
        url = f"ws://127.0.0.1:{port}"
        result = await login(url, "saxta.example"), await login(url, f"127.0.0.1:{port}")
        server.close()
        await server.wait_closed()
        return result

    assert asyncio.run(scenario()) == ("error", "welcome")


def test_relay_host_matches_browser_format():
    assert relay_host("wss://Chat.Example.com:443/ws") == "chat.example.com"
    assert relay_host("ws://127.0.0.1:8765") == "127.0.0.1:8765"
    assert relay_host("ws://[::1]:80/ws") == "[::1]"
