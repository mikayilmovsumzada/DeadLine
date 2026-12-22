// DeadLine rele serveri (Durable Object, WebSocket Hibernation).
// Protokol Python versiyası ilə eynidir: pyencrypt/chat/relay.py.
//
// Server mesajların içini oxuya bilmir (uçdan-uca şifrələmə) və heç nə loga yazmır.
// Ürək döyüntüsü: klient hər 20 san. {"type":"ping"} göndərir, Cloudflare özü {"type":"pong"} cavabı verir
// (Durable Object oyanmır). Ping göndərməyi dayandıran (donmuş/itmiş) bağlantı bağlanır ki, kontaktlar onu
// yalançı "onlayn" görməsin.
// Qorunmalar: Ed25519 challenge ilə giriş, qarşılıqlı kontakt qaydası (yad adam nə mesaj göndərə,
// nə də onlayn olub-olmadığını görə bilir), ölçü/sürət/qoşulma limitləri.

import { DurableObject } from "cloudflare:workers";
import { b64decode, b64encode, checkCard, concat } from "./card.ts";

const RELAY_CONTEXT = new TextEncoder().encode("pyencrypt-relay-v2|"); // imza server ünvanını da əhatə edir
const RELAY_CONTEXT_V1 = new TextEncoder().encode("pyencrypt-relay-v1|"); // köhnə masaüstü klientlər
const MAX_FRAME = 64 * 1024;
const AUTH_TIMEOUT_MS = 10_000;
const IDLE_MS = 70_000; // 20 san.-lik pinglərdən 3-ü gəlməsə bağlantı ölü sayılır
const SWEEP_MS = 30_000;
const PING = '{"type":"ping"}';
const PONG = '{"type":"pong"}';
const RATE_LIMIT = 30;
const RATE_WINDOW_MS = 10_000;
const MAX_WATCH = 200;
const MAX_CLIENTS = 500;
const MAX_PER_IP = 8;
const ALLOWED_DATA = new Set(["hs1", "hs2", "msg"]);

interface Attachment {
	id: string | null; // giriş edəndən sonra relay_id
	nonce: string;
	ip: string;
	host: string;
	t: number;
}

const att = (ws: WebSocket) => ws.deserializeAttachment() as Attachment | null;
const isOpen = (ws: WebSocket) => ws.readyState === WebSocket.OPEN;

function send(ws: WebSocket, obj: unknown) {
	try {
		ws.send(JSON.stringify(obj));
	} catch {
		// bağlanmış socket
	}
}

function close(ws: WebSocket, code: number, reason: string) {
	try {
		ws.close(code, reason);
	} catch {
		// artıq bağlıdır
	}
}

export class Relay extends DurableObject {
	private clients = new Map<string, WebSocket>();
	private watching = new Map<string, Set<string>>();
	private stamps = new WeakMap<WebSocket, number[]>();

	constructor(ctx: DurableObjectState, env: unknown) {
		super(ctx, env as never);
		ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair(PING, PONG));
		// Yuxudan (hibernation) oyananda yaddaşdakı cədvəlləri bərpa et.
		// Bağlanmaqda olan köhnə socket-lər nəzərə alınmır: əks halda mesajlar ölü bağlantıya gedər,
		// o bağlananda isə kontakt səhvən "oflayn" görünərdi.
		ctx.blockConcurrencyWhile(async () => {
			const since = new Map<string, number>();
			for (const ws of ctx.getWebSockets()) {
				const a = att(ws);
				if (!a?.id || !isOpen(ws)) continue;
				if ((since.get(a.id) ?? -1) > a.t) continue;
				since.set(a.id, a.t);
				this.clients.set(a.id, ws);
			}
			for (const id of this.clients.keys()) {
				const saved = await ctx.storage.get<string[]>(`w:${id}`);
				this.watching.set(id, new Set(saved ?? []));
			}
		});
	}

	private mutual(a: string, b: string): boolean {
		return !!this.watching.get(a)?.has(b) && !!this.watching.get(b)?.has(a);
	}

	private presence(to: string, about: string, online: boolean) {
		const ws = this.clients.get(to);
		if (ws) send(ws, { type: "presence", id: about, online });
	}

	/** Girişi gecikən və ürək döyüntüsü kəsilən bağlantıları bağlayır. Açıq bağlantı qalıbsa true. */
	private async sweep() {
		const now = Date.now();
		let alive = false;
		for (const ws of this.ctx.getWebSockets()) {
			const a = att(ws);
			if (!a || !isOpen(ws)) continue;
			if (!a.id) {
				if (now - a.t > AUTH_TIMEOUT_MS) close(ws, 4001, "auth timeout");
				else alive = true;
				continue;
			}
			// Köhnə masaüstü versiyası ping göndərmir: onu yalnız ping göndərməyə başlayıbsa yoxlayırıq
			const last = this.ctx.getWebSocketAutoResponseTimestamp(ws);
			if (last && now - last.getTime() > IDLE_MS) {
				await this.cleanup(ws);
				close(ws, 4002, "heartbeat timeout");
				continue;
			}
			alive = true;
		}
		return alive;
	}

	private async ensureAlarm(ms: number) {
		const at = await this.ctx.storage.getAlarm();
		if (at === null || at > Date.now() + ms) await this.ctx.storage.setAlarm(Date.now() + ms);
	}

	async alarm() {
		if (await this.sweep()) await this.ctx.storage.setAlarm(Date.now() + SWEEP_MS);
	}

	async fetch(request: Request): Promise<Response> {
		await this.sweep();
		const ip = request.headers.get("CF-Connecting-IP") ?? "local";
		const sockets = this.ctx.getWebSockets().filter(isOpen);
		const fromIp = sockets.filter((ws) => att(ws)?.ip === ip).length;
		if (sockets.length >= MAX_CLIENTS || fromIp >= MAX_PER_IP) {
			return new Response("Server məşğuldur", { status: 503 });
		}
		const pair = new WebSocketPair();
		const [client, server] = Object.values(pair);
		this.ctx.acceptWebSocket(server);
		const nonce = b64encode(crypto.getRandomValues(new Uint8Array(32)));
		const host = new URL(request.url).host;
		server.serializeAttachment({ id: null, nonce, ip, host, t: Date.now() } satisfies Attachment);
		send(server, { type: "challenge", nonce });
		await this.ensureAlarm(AUTH_TIMEOUT_MS + 500);
		return new Response(null, { status: 101, webSocket: client });
	}

	async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer) {
		if (typeof message !== "string" || message.length > MAX_FRAME) {
			close(ws, 1009, "too big");
			return;
		}
		const now = Date.now();
		const stamps = (this.stamps.get(ws) ?? []).filter((t) => now - t < RATE_WINDOW_MS);
		stamps.push(now);
		this.stamps.set(ws, stamps);
		if (stamps.length > RATE_LIMIT) {
			send(ws, { type: "error", code: "rate_limited" });
			return;
		}
		let msg: Record<string, unknown>;
		try {
			msg = JSON.parse(message);
			if (!msg || typeof msg !== "object") throw new Error();
		} catch {
			send(ws, { type: "error", code: "bad_request" });
			return;
		}
		const a = att(ws);
		if (!a) return close(ws, 1011, "state lost");
		if (!a.id) return this.authenticate(ws, a, msg);

		const cid = a.id;
		if (msg.type === "watch" && Array.isArray(msg.ids)) {
			await this.onWatch(cid, msg.ids);
		} else if (msg.type === "send") {
			const to = msg.to;
			const data = msg.data as Record<string, unknown> | null;
			if (typeof to !== "string" || !data || typeof data !== "object" || !ALLOWED_DATA.has(String(data.type))) {
				send(ws, { type: "error", code: "bad_request" });
				return;
			}
			const target = this.clients.get(to);
			if (!target || !this.mutual(cid, to)) {
				// Qarşılıqlı kontakt deyilsə də "offline": kiminsə onlayn olduğu bilinməsin
				send(ws, { type: "error", code: "offline", to });
				return;
			}
			send(target, { type: "deliver", from: cid, data });
		} else {
			send(ws, { type: "error", code: "bad_request" });
		}
	}

	private async authenticate(ws: WebSocket, a: Attachment, msg: Record<string, unknown>) {
		let id: string;
		try {
			if (msg.type !== "auth") throw new Error();
			const card = await checkCard(msg.card);
			const sig = b64decode(msg.sig);
			const nonce = b64decode(a.nonce);
			const bound = concat(RELAY_CONTEXT, new TextEncoder().encode(`${a.host}|`), nonce);
			const ok =
				(await crypto.subtle.verify("Ed25519", card.ed, sig, bound)) ||
				(await crypto.subtle.verify("Ed25519", card.ed, sig, concat(RELAY_CONTEXT_V1, nonce)));
			if (!ok) throw new Error();
			id = card.id;
		} catch {
			send(ws, { type: "error", code: "auth_failed" });
			close(ws, 4001, "auth failed");
			return;
		}
		const old = this.clients.get(id);
		if (old && old !== ws) {
			await this.cleanup(old);
			close(old, 4000, "replaced by new connection");
		}
		ws.serializeAttachment({ ...a, id } satisfies Attachment);
		this.clients.set(id, ws);
		this.watching.set(id, new Set());
		await this.ctx.storage.delete(`w:${id}`);
		send(ws, { type: "welcome", id });
	}

	private async onWatch(cid: string, ids: unknown[]) {
		const targets = new Set(
			ids.slice(0, MAX_WATCH).filter((i): i is string => typeof i === "string" && /^[0-9a-f]{64}$/.test(i) && i !== cid),
		);
		const old = this.watching.get(cid) ?? new Set<string>();
		this.watching.set(cid, targets);
		await this.ctx.storage.put(`w:${cid}`, [...targets]);
		for (const t of targets) {
			if (!old.has(t) && this.mutual(cid, t) && this.clients.has(t)) {
				this.presence(cid, t, true);
				this.presence(t, cid, true);
			}
		}
		for (const t of old) {
			if (!targets.has(t) && this.clients.has(t) && this.watching.get(t)?.has(cid)) {
				this.presence(cid, t, false);
				this.presence(t, cid, false);
			}
		}
	}

	private async cleanup(ws: WebSocket) {
		const a = att(ws);
		if (!a?.id || this.clients.get(a.id) !== ws) return;
		const peers = [...(this.watching.get(a.id) ?? [])].filter((t) => this.mutual(a.id!, t));
		try {
			ws.serializeAttachment({ ...a, id: null } satisfies Attachment); // bərpada bu socket artıq sayılmasın
		} catch {
			// socket artıq bağlıdır
		}
		this.clients.delete(a.id);
		this.watching.delete(a.id);
		await this.ctx.storage.delete(`w:${a.id}`);
		for (const t of peers) this.presence(t, a.id, false);
	}

	async webSocketClose(ws: WebSocket) {
		await this.cleanup(ws);
		close(ws, 1000, "bye");
	}

	async webSocketError(ws: WebSocket) {
		await this.cleanup(ws);
	}
}
