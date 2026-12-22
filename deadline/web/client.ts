// Rele serverə qoşulma və şifrəli sessiyalar (Python: pyencrypt/chat/client.py ilə eyni məntiq).

import { ChatSession, type Contact, type Identity, ProtocolError, signRelayChallenge, unb64 } from "./crypto.ts";

export type ConnState = "connecting" | "online" | "reconnecting" | "offline";

export type ChatEvent =
	| { kind: "status"; state: ConnState; text: string }
	| { kind: "presence"; id: string; online: boolean }
	| { kind: "session"; id: string; code: string }
	| { kind: "wire"; id: string; direction: "in" | "out"; data: Record<string, unknown> }
	| { kind: "message"; id: string; text: string; ts: number; mine: boolean }
	| { kind: "error"; text: string; id?: string };

const PING = '{"type":"ping"}'; // server bu mətnə avtomatik {"type":"pong"} cavabı verir
const PING_EVERY_MS = 20_000;
const PONG_WAIT_MS = 10_000;
const OPEN_TIMEOUT_MS = 15_000;
const BACKOFF_S = [1, 2, 4, 8, 15, 30];

export class ChatClient {
	private ws: WebSocket | null = null;
	private authed = false;
	private stopped = true;
	private attempt = 0;
	private retryTimer: ReturnType<typeof setTimeout> | undefined;
	private openTimer: ReturnType<typeof setTimeout> | undefined;
	private pingTimer: ReturnType<typeof setInterval> | undefined;
	private pongTimer: ReturnType<typeof setTimeout> | undefined;
	private sessions = new Map<string, ChatSession>();
	private outbox = new Map<string, string[]>();
	private queue: Promise<void> = Promise.resolve();
	readonly online = new Set<string>();

	constructor(
		private me: Identity,
		private contacts: () => Contact[],
		private url: string,
		private emit: (e: ChatEvent) => void,
	) {}

	get connected() {
		return this.authed && this.ws?.readyState === WebSocket.OPEN;
	}

	/** Bütün işlər növbə ilə: sayğaclar və sessiyalar heç vaxt qarışmır. */
	private enqueue(fn: () => Promise<void> | void) {
		this.queue = this.queue.then(fn).catch((e) => {
			this.emit({ kind: "error", text: e instanceof ProtocolError ? e.message : "Gözlənilməz xəta baş verdi." });
		});
	}

	private find(id: string) {
		return this.contacts().find((c) => c.id === id);
	}

	/** Qoşulur və bağlantı kəsiləndə özü yenidən qoşulur (istifadəçi "Ayrıl" basana qədər). */
	start() {
		this.stopped = false;
		this.attempt = 0;
		this.open();
	}

	/** İstifadəçi ayrılır: bu klientdən artıq heç bir hadisə gəlmir. */
	stop() {
		this.stopped = true;
		clearTimeout(this.retryTimer);
		const ws = this.detach();
		try {
			ws?.close(1000);
		} catch {
			// artıq bağlıdır
		}
		this.emit({ kind: "status", state: "offline", text: "Oflayn" });
	}

	/** Səhifə yenidən görünəndə və ya internet qayıdanda: bağlantını dərhal yoxla. */
	check() {
		if (this.stopped) return;
		if (!this.ws) {
			clearTimeout(this.retryTimer);
			this.open();
		} else if (this.authed) this.ping(5_000);
	}

	private open() {
		if (this.stopped) return;
		let ws: WebSocket;
		try {
			ws = new WebSocket(this.url);
		} catch {
			return this.lost("Serverə qoşulmaq olmadı.");
		}
		this.ws = ws;
		this.emit({ kind: "status", state: this.attempt ? "reconnecting" : "connecting", text: this.attempt ? "Yenidən qoşulur…" : "Qoşulur…" });
		this.openTimer = setTimeout(() => this.ws === ws && !this.authed && this.lost("Server cavab vermir."), OPEN_TIMEOUT_MS);
		ws.onmessage = (ev) => {
			if (this.ws === ws) this.enqueue(() => this.handle(ws, ev.data));
		};
		ws.onclose = () => {
			if (this.ws === ws) this.lost("Bağlantı kəsildi.");
		};
	}

	/** Cari socket-i ayırır və sessiya məlumatlarını silir. Köhnə socket-in hadisələri bundan sonra nəzərə alınmır. */
	private detach() {
		const ws = this.ws;
		this.ws = null;
		this.authed = false;
		clearTimeout(this.openTimer);
		clearInterval(this.pingTimer);
		clearTimeout(this.pongTimer);
		this.pongTimer = undefined;
		this.sessions.clear(); // sessiya açarları yaddaşdan atılır
		this.outbox.clear();
		this.online.clear();
		return ws;
	}

	private lost(reason: string) {
		const ws = this.detach();
		try {
			ws?.close();
		} catch {
			// artıq bağlıdır
		}
		if (this.stopped) return;
		const delay = BACKOFF_S[Math.min(this.attempt, BACKOFF_S.length - 1)];
		this.attempt++;
		this.emit({ kind: "status", state: "reconnecting", text: `${reason} ${delay} san. sonra yenidən qoşulur…` });
		clearTimeout(this.retryTimer);
		this.retryTimer = setTimeout(() => this.open(), delay * 1000);
	}

	private ping(wait = PONG_WAIT_MS) {
		const ws = this.ws;
		if (!ws || ws.readyState !== WebSocket.OPEN) return this.lost("Bağlantı kəsildi.");
		try {
			ws.send(PING);
		} catch {
			return this.lost("Bağlantı kəsildi.");
		}
		if (this.pongTimer === undefined) {
			this.pongTimer = setTimeout(() => this.ws === ws && this.lost("Server cavab vermir."), wait);
		}
	}

	watch() {
		if (this.connected) this.ws!.send(JSON.stringify({ type: "watch", ids: this.contacts().map((c) => c.id) }));
	}

	private send(contact: Contact, data: Record<string, unknown>) {
		if (!this.ws || this.ws.readyState !== WebSocket.OPEN) throw new ProtocolError("Serverə qoşulu deyilsən.");
		this.ws.send(JSON.stringify({ type: "send", to: contact.id, data }));
		this.emit({ kind: "wire", id: contact.id, direction: "out", data });
	}

	private async startSession(contact: Contact) {
		const session = new ChatSession(this.me, contact);
		this.sessions.set(contact.id, session);
		this.send(contact, await session.start());
	}

	sendText(contact: Contact, text: string) {
		this.enqueue(() => this.doSend(contact, text.trim()));
	}

	private async doSend(contact: Contact, text: string) {
		if (!text) return;
		if (!this.connected) throw new ProtocolError("Serverə qoşulu deyilsən.");
		if (!this.online.has(contact.id)) {
			this.emit({ kind: "error", id: contact.id, text: `${contact.card.name} hazırda oflayndır, mesaj göndərilmədi.` });
			return;
		}
		const session = this.sessions.get(contact.id);
		if (!session || !session.established) {
			const box = this.outbox.get(contact.id) ?? [];
			box.push(text);
			this.outbox.set(contact.id, box);
			if (!session) await this.startSession(contact);
			return;
		}
		try {
			this.send(contact, await session.seal(text));
		} catch (e) {
			if (e instanceof ProtocolError) return this.emit({ kind: "error", id: contact.id, text: e.message });
			throw e;
		}
		this.emit({ kind: "message", id: contact.id, text, ts: Math.floor(Date.now() / 1000), mine: true });
	}

	private async flush(contact: Contact) {
		const box = this.outbox.get(contact.id) ?? [];
		this.outbox.delete(contact.id);
		for (const text of box) await this.doSend(contact, text);
	}

	private async handle(ws: WebSocket, raw: unknown) {
		if (typeof raw !== "string") return;
		let msg: Record<string, unknown>;
		try {
			msg = JSON.parse(raw);
		} catch {
			return;
		}
		if (msg.type === "pong") {
			clearTimeout(this.pongTimer);
			this.pongTimer = undefined;
			return;
		}
		if (!this.authed) {
			if (msg.type === "challenge") {
				const sig = await signRelayChallenge(this.me, new URL(this.url).host, unb64(msg.nonce, 32));
				ws.send(JSON.stringify({ type: "auth", card: this.me.contact.card, sig }));
			} else if (msg.type === "welcome") {
				if (msg.id !== this.me.contact.id) {
					ws.close();
					throw new ProtocolError("Server kimliyi təsdiqləmədi.");
				}
				this.authed = true;
				this.attempt = 0;
				clearTimeout(this.openTimer);
				this.pingTimer = setInterval(() => this.ping(), PING_EVERY_MS);
				this.emit({ kind: "status", state: "online", text: "Qoşulub" });
				this.watch();
			} else if (msg.type === "error") {
				// Giriş rədd olundusa təkrar cəhd mənasızdır
				this.emit({ kind: "error", text: "Server girişi qəbul etmədi." });
				this.stop();
			}
			return;
		}
		if (msg.type === "presence" && typeof msg.id === "string") {
			await this.onPresence(msg.id, msg.online === true);
		} else if (msg.type === "deliver" && typeof msg.from === "string" && msg.data && typeof msg.data === "object") {
			await this.onDeliver(msg.from, msg.data as Record<string, unknown>);
		} else if (msg.type === "error") {
			if (msg.code === "offline" && typeof msg.to === "string") {
				this.online.delete(msg.to);
				this.emit({ kind: "presence", id: msg.to, online: false });
			} else if (msg.code === "rate_limited") {
				this.emit({ kind: "error", text: "Çox tez-tez mesaj göndərilir, bir az gözlə." });
			}
		}
	}

	private async onPresence(id: string, online: boolean) {
		const contact = this.find(id);
		if (!contact) return;
		if (online) {
			this.online.add(id);
			this.emit({ kind: "presence", id, online: true });
			const s = this.sessions.get(id);
			if ((!s || !s.established) && this.me.contact.id < id) await this.startSession(contact); // kiçik id başlayır
		} else {
			this.online.delete(id);
			this.sessions.delete(id);
			this.outbox.delete(id);
			this.emit({ kind: "presence", id, online: false });
		}
	}

	private async onDeliver(id: string, data: Record<string, unknown>) {
		const contact = this.find(id);
		if (!contact) return this.emit({ kind: "error", text: "Naməlum göndərəndən mesaj gəldi və rədd edildi." });
		this.emit({ kind: "wire", id, direction: "in", data });
		try {
			if (data.type === "hs1") {
				const current = this.sessions.get(id);
				if (current && current.initiator && !current.established && this.me.contact.id < id) return;
				const session = new ChatSession(this.me, contact);
				const reply = await session.accept(data);
				this.sessions.set(id, session);
				this.send(contact, reply);
				this.emit({ kind: "session", id, code: session.code });
				await this.flush(contact);
			} else if (data.type === "hs2") {
				const session = this.sessions.get(id);
				if (!session) return;
				await session.finish(data);
				this.emit({ kind: "session", id, code: session.code });
				await this.flush(contact);
			} else if (data.type === "msg") {
				const session = this.sessions.get(id);
				if (!session?.established) throw new ProtocolError("Sessiyasız mesaj gəldi və rədd edildi.");
				const { text, ts } = await session.open(data);
				this.emit({ kind: "message", id, text, ts, mine: false });
			}
		} catch (e) {
			if (e instanceof ProtocolError) return this.emit({ kind: "error", id, text: e.message });
			throw e;
		}
	}
}
