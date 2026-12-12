// Rele serverə qoşulma və şifrəli sessiyalar (Python: pyencrypt/chat/client.py ilə eyni məntiq).

import { ChatSession, type Contact, type Identity, ProtocolError, signRelayChallenge, unb64 } from "./crypto.ts";

export type ChatEvent =
	| { kind: "status"; connected: boolean; text: string }
	| { kind: "presence"; id: string; online: boolean }
	| { kind: "session"; id: string; code: string }
	| { kind: "wire"; id: string; direction: "in" | "out"; data: Record<string, unknown> }
	| { kind: "message"; id: string; text: string; ts: number; mine: boolean }
	| { kind: "error"; text: string; id?: string };

export class ChatClient {
	private ws: WebSocket | null = null;
	private authed = false;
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

	connect() {
		const ws = new WebSocket(this.url);
		this.ws = ws;
		this.emit({ kind: "status", connected: false, text: "Qoşulur…" });
		ws.onmessage = (ev) => this.enqueue(() => this.handle(ws, ev.data));
		ws.onclose = () => {
			if (this.ws !== ws) return;
			this.ws = null;
			this.authed = false;
			this.sessions.clear(); // sessiya açarları yaddaşdan atılır
			this.outbox.clear();
			this.online.clear();
			this.emit({ kind: "status", connected: false, text: "Bağlantı kəsildi" });
		};
	}

	disconnect() {
		this.ws?.close();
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
		if (!this.authed) {
			if (msg.type === "challenge") {
				const sig = await signRelayChallenge(this.me, unb64(msg.nonce, 32));
				ws.send(JSON.stringify({ type: "auth", card: this.me.contact.card, sig }));
			} else if (msg.type === "welcome") {
				if (msg.id !== this.me.contact.id) {
					ws.close();
					throw new ProtocolError("Server kimliyi təsdiqləmədi.");
				}
				this.authed = true;
				this.emit({ kind: "status", connected: true, text: "Qoşulub" });
				this.watch();
			} else if (msg.type === "error") {
				this.emit({ kind: "error", text: "Server girişi qəbul etmədi." });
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
