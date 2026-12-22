// Brauzer üçün DeadLine kriptoqrafiyası (WebCrypto). Python versiyası ilə tam uyğundur:
// kart və barmaq izi = pyencrypt/keys.py, chat protokolu = pyencrypt/chat/protocol.py.

const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: true });
const subtle = crypto.subtle;
export type Bytes = Uint8Array<ArrayBuffer>;

export const CARD_FORMAT = "pyencrypt-card-v1";
export const PROTO = te.encode("pyencrypt-chat-v1");
export const RELAY_CONTEXT = te.encode("pyencrypt-relay-v2|");
export const PAD_BLOCK = 256;
export const MAX_TEXT = 4000;
export const MIN_PASSPHRASE = 8;
const IDENTITY_FORMAT = "deadline-web-identity-v1";
const PBKDF2_ITERATIONS = 600_000;

// ---------------- köməkçilər ----------------

export function b64(bytes: Bytes): string {
	let bin = "";
	for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
	return btoa(bin);
}

export function unb64(value: unknown, size?: number): Bytes {
	if (typeof value !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw new ProtocolError("Yararsız base64.");
	const bin = atob(value);
	const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
	if (size !== undefined && out.length !== size) throw new ProtocolError("Yararsız uzunluq.");
	return out;
}

export function concat(...parts: Bytes[]): Bytes {
	const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
	let off = 0;
	for (const p of parts) {
		out.set(p, off);
		off += p.length;
	}
	return out;
}

export const hex = (b: Bytes) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (data: Bytes) => new Uint8Array(await subtle.digest("SHA-256", data));
const raw = async (key: CryptoKey) => new Uint8Array(await subtle.exportKey("raw", key));

function u64(n: number): Bytes {
	const out = new Uint8Array(8);
	new DataView(out.buffer).setBigUint64(0, BigInt(n));
	return out;
}

export class ProtocolError extends Error {}

export function formatFingerprint(digest: Bytes): string {
	const h = hex(digest.subarray(0, 16)).toUpperCase();
	return h.match(/.{4}/g)!.join(" ");
}

export function webCryptoSupported(): Promise<boolean> {
	return subtle
		.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])
		.then(() => subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]))
		.then(() => true)
		.catch(() => false);
}

// ---------------- kart (açıq açarlar) ----------------

export interface Card {
	format: string;
	name: string;
	rsa: string;
	ed25519: string;
	x25519: string;
}

export interface Contact {
	card: Card;
	id: string; // relay_id: barmaq izinin tam hex-i
	fingerprint: string;
	ed: CryptoKey;
	fp: Bytes;
}

function pemToDer(pem: string): Bytes {
	const m = pem.match(/^-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----\s*$/);
	if (!m) throw new ProtocolError("Kartdakı RSA açarı yararsızdır.");
	return unb64(m[1].replace(/\s+/g, ""));
}

function derToPem(der: Bytes): string {
	const body = b64(der).match(/.{1,64}/g)!.join("\n");
	return `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`;
}

export async function loadCard(input: unknown): Promise<Contact> {
	const c = input as Card;
	if (!c || typeof c !== "object" || c.format !== CARD_FORMAT) throw new ProtocolError("Bu DeadLine kartı deyil.");
	if (typeof c.name !== "string" || typeof c.rsa !== "string") throw new ProtocolError("Kart natamamdır.");
	const der = pemToDer(c.rsa);
	let rsa: CryptoKey;
	try {
		rsa = await subtle.importKey("spki", der, { name: "RSA-OAEP", hash: "SHA-256" }, true, ["encrypt"]);
	} catch {
		throw new ProtocolError("Kartdakı RSA açarı yararsızdır.");
	}
	if ((rsa.algorithm as RsaHashedKeyAlgorithm).modulusLength < 2048) {
		throw new ProtocolError("Kartdakı RSA açarı zəifdir (ən azı 2048 bit lazımdır).");
	}
	const edRaw = unb64(c.ed25519, 32);
	const xRaw = unb64(c.x25519, 32);
	const ed = await subtle.importKey("raw", edRaw, { name: "Ed25519" }, false, ["verify"]);
	await subtle.importKey("raw", xRaw, { name: "X25519" }, false, []);
	const fp = await sha256(concat(te.encode("pyencrypt-card-v1\0"), der, edRaw, xRaw));
	const card: Card = { format: CARD_FORMAT, name: c.name.trim().slice(0, 80) || "user", rsa: c.rsa, ed25519: c.ed25519, x25519: c.x25519 };
	return { card, id: hex(fp), fingerprint: formatFingerprint(fp), ed, fp };
}

// ---------------- kimlik (gizli açarlar) ----------------

export interface Identity {
	name: string;
	contact: Contact; // öz kartın
	edPrivate: CryptoKey;
	seenHs1: Set<string>; // qəbul olunmuş hs1 açarları (yalnız yaddaşda): təkrar sorğu rədd edilir
}

interface StoredIdentity {
	format: string;
	name: string;
	card: Card;
	kdf: { name: "PBKDF2"; hash: "SHA-256"; iterations: number; salt: string };
	nonce: string;
	keys: string;
}

async function passKey(passphrase: string, salt: Bytes, iterations: number): Promise<CryptoKey> {
	const base = await subtle.importKey("raw", te.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
	return subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, base, { name: "AES-GCM", length: 256 }, false, [
		"encrypt",
		"decrypt",
	]);
}

const identityAad = (s: Pick<StoredIdentity, "name" | "kdf" | "card">) =>
	te.encode(JSON.stringify({ format: IDENTITY_FORMAT, name: s.name, kdf: s.kdf, card: s.card }));

/** Yeni açarlar yaradır və parolla şifrələnmiş halda saxlamaq üçün obyekt qaytarır. */
export async function createIdentity(name: string, passphrase: string): Promise<{ stored: StoredIdentity; identity: Identity }> {
	if (passphrase.length < MIN_PASSPHRASE) throw new ProtocolError(`Parol ən azı ${MIN_PASSPHRASE} simvol olmalıdır.`);
	name = name.trim().slice(0, 80) || "user";
	const rsa = await subtle.generateKey(
		{ name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
		true,
		["encrypt", "decrypt"],
	);
	const ed = (await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
	const x = (await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
	const card: Card = {
		format: CARD_FORMAT,
		name,
		rsa: derToPem(new Uint8Array(await subtle.exportKey("spki", rsa.publicKey))),
		ed25519: b64(await raw(ed.publicKey)),
		x25519: b64(await raw(x.publicKey)),
	};
	const pkcs8 = async (k: CryptoKey) => b64(new Uint8Array(await subtle.exportKey("pkcs8", k)));
	const secret = te.encode(JSON.stringify({ rsa: await pkcs8(rsa.privateKey), ed25519: await pkcs8(ed.privateKey), x25519: await pkcs8(x.privateKey) }));
	const salt = crypto.getRandomValues(new Uint8Array(16));
	const nonce = crypto.getRandomValues(new Uint8Array(12));
	const kdf = { name: "PBKDF2" as const, hash: "SHA-256" as const, iterations: PBKDF2_ITERATIONS, salt: b64(salt) };
	const key = await passKey(passphrase, salt, PBKDF2_ITERATIONS);
	const sealed = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: identityAad({ name, kdf, card }) }, key, secret));
	const stored: StoredIdentity = { format: IDENTITY_FORMAT, name, card, kdf, nonce: b64(nonce), keys: b64(sealed) };
	return { stored, identity: await unlockIdentity(stored, passphrase) };
}

export async function unlockIdentity(stored: StoredIdentity, passphrase: string): Promise<Identity> {
	if (stored?.format !== IDENTITY_FORMAT) throw new ProtocolError("Saxlanmış açarlar tanınmadı.");
	const it = stored.kdf.iterations;
	if (!(it >= 100_000 && it <= 5_000_000)) throw new ProtocolError("Saxlanmış açarlar zədələnib.");
	const key = await passKey(passphrase, unb64(stored.kdf.salt), it);
	let plain: Bytes;
	try {
		plain = new Uint8Array(
			await subtle.decrypt({ name: "AES-GCM", iv: unb64(stored.nonce, 12), additionalData: identityAad(stored) }, key, unb64(stored.keys)),
		);
	} catch {
		throw new ProtocolError("Parol səhvdir.");
	}
	const keys = JSON.parse(td.decode(plain));
	// Gizli açar yaddaşa "çıxarıla bilməz" (non-extractable) kimi yüklənir
	const edPrivate = await subtle.importKey("pkcs8", unb64(keys.ed25519), { name: "Ed25519" }, false, ["sign"]);
	plain.fill(0);
	const contact = await loadCard(stored.card);
	return { name: stored.name, contact, edPrivate, seenHs1: new Set() };
}

export type { StoredIdentity };

const sign = async (id: Identity, data: Bytes) => new Uint8Array(await subtle.sign("Ed25519", id.edPrivate, data));

export async function signRelayChallenge(id: Identity, host: string, nonce: Bytes): Promise<string> {
	return b64(await sign(id, concat(RELAY_CONTEXT, te.encode(`${host}|`), nonce)));
}

// ---------------- chat sessiyası ----------------

export function pad(data: Bytes): Bytes {
	const len = 2 + data.length;
	const out = new Uint8Array(Math.ceil(len / PAD_BLOCK) * PAD_BLOCK);
	new DataView(out.buffer).setUint16(0, data.length);
	out.set(data, 2);
	return out;
}

export function unpad(data: Bytes): Bytes {
	if (data.length < 2) throw new ProtocolError("Yararsız mesaj.");
	const len = new DataView(data.buffer, data.byteOffset).getUint16(0);
	if (len > data.length - 2) throw new ProtocolError("Yararsız mesaj.");
	return data.subarray(2, 2 + len);
}

export class ChatSession {
	initiator: boolean | null = null;
	established = false;
	code = "";
	private eph: CryptoKeyPair | null = null;
	private eInit = new Uint8Array();
	private th = new Uint8Array();
	private sendKey: CryptoKey | null = null;
	private recvKey: CryptoKey | null = null;
	private sendCounter = 0;
	private recvCounter = 0;

	constructor(
		private me: Identity,
		private peer: Contact,
	) {}

	private async verify(sig: Bytes, message: Bytes) {
		if (!(await subtle.verify("Ed25519", this.peer.ed, sig, message))) {
			throw new ProtocolError("Əl sıxma imzası yanlışdır: qarşı tərəf saxta ola bilər (MITM?).");
		}
	}

	async start() {
		this.eph = (await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
		this.initiator = true;
		this.eInit = await raw(this.eph.publicKey);
		const sig = await sign(this.me, concat(PROTO, te.encode("|hs1|"), this.me.contact.fp, this.peer.fp, this.eInit));
		return { type: "hs1", eph: b64(this.eInit), sig: b64(sig) };
	}

	async accept(hs1: Record<string, unknown>) {
		const eA = unb64(hs1.eph, 32);
		await this.verify(unb64(hs1.sig, 64), concat(PROTO, te.encode("|hs1|"), this.peer.fp, this.me.contact.fp, eA));
		const seen = `${this.peer.id}:${hex(eA)}`;
		if (this.me.seenHs1.has(seen)) throw new ProtocolError("Təkrarlanmış qoşulma sorğusu rədd edildi (replay qorunması).");
		this.me.seenHs1.add(seen);
		this.eph = (await subtle.generateKey({ name: "X25519" }, false, ["deriveBits"])) as CryptoKeyPair;
		this.initiator = false;
		const eB = await raw(this.eph.publicKey);
		const sig = await sign(this.me, concat(PROTO, te.encode("|hs2|"), this.peer.fp, this.me.contact.fp, eA, eB));
		await this.derive(eA, eB, eA);
		return { type: "hs2", eph: b64(eB), sig: b64(sig) };
	}

	async finish(hs2: Record<string, unknown>) {
		if (!this.initiator || !this.eph || this.established) throw new ProtocolError("Gözlənilməz hs2.");
		const eB = unb64(hs2.eph, 32);
		await this.verify(unb64(hs2.sig, 64), concat(PROTO, te.encode("|hs2|"), this.me.contact.fp, this.peer.fp, this.eInit, eB));
		await this.derive(this.eInit, eB, eB);
	}

	private async derive(eA: Bytes, eB: Bytes, peerEph: Bytes) {
		let shared: Bytes;
		try {
			const pub = await subtle.importKey("raw", peerEph, { name: "X25519" }, false, []);
			shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: pub }, this.eph!.privateKey, 256));
		} catch {
			throw new ProtocolError("Yararsız müvəqqəti açar.");
		}
		const [initFp, respFp] = this.initiator ? [this.me.contact.fp, this.peer.fp] : [this.peer.fp, this.me.contact.fp];
		this.th = await sha256(concat(PROTO, initFp, respFp, eA, eB));
		const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
		const okm = new Uint8Array(
			await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: this.th, info: concat(PROTO, te.encode(" keys")) }, ikm, 512),
		);
		const aes = (k: Bytes) => subtle.importKey("raw", k, "AES-GCM", false, ["encrypt", "decrypt"]);
		const i2r = await aes(okm.subarray(0, 32));
		const r2i = await aes(okm.subarray(32));
		[this.sendKey, this.recvKey] = this.initiator ? [i2r, r2i] : [r2i, i2r];
		okm.fill(0);
		shared.fill(0);
		this.eph = null; // müvəqqəti gizli açar atılır → forward secrecy
		this.established = true;
		this.code = hex(this.th.subarray(0, 6)).toUpperCase().match(/.{4}/g)!.join(" ");
	}

	private aad(n: number) {
		return concat(PROTO, this.th, u64(n));
	}

	private static nonce(n: number) {
		return concat(new Uint8Array(4), u64(n));
	}

	async seal(text: string) {
		if (!this.established) throw new ProtocolError("Sessiya hələ qurulmayıb.");
		if ([...text].length > MAX_TEXT) throw new ProtocolError(`Mesaj çox uzundur (ən çox ${MAX_TEXT} simvol).`);
		const payload = te.encode(JSON.stringify({ m: text, ts: Math.floor(Date.now() / 1000) }));
		const n = this.sendCounter++;
		const ct = new Uint8Array(
			await subtle.encrypt({ name: "AES-GCM", iv: ChatSession.nonce(n), additionalData: this.aad(n) }, this.sendKey!, pad(payload)),
		);
		return { type: "msg", n, c: b64(ct) };
	}

	async open(msg: Record<string, unknown>): Promise<{ text: string; ts: number }> {
		if (!this.established) throw new ProtocolError("Sessiya hələ qurulmayıb.");
		const n = msg.n;
		if (typeof n !== "number" || n !== this.recvCounter) {
			throw new ProtocolError("Təkrarlanmış və ya sırası pozulmuş mesaj rədd edildi (replay qorunması).");
		}
		const ct = unb64(msg.c);
		if (ct.length > MAX_TEXT * 4 + 512 + 16) throw new ProtocolError("Mesaj çox böyükdür.");
		let padded: Bytes;
		try {
			padded = new Uint8Array(
				await subtle.decrypt({ name: "AES-GCM", iv: ChatSession.nonce(n), additionalData: this.aad(n) }, this.recvKey!, ct),
			);
		} catch {
			throw new ProtocolError("Mesaj yolda dəyişdirilib və ya saxtadır.");
		}
		this.recvCounter++;
		try {
			const data = JSON.parse(td.decode(unpad(padded)));
			return { text: String(data.m), ts: Number(data.ts) || 0 };
		} catch {
			throw new ProtocolError("Mesajın içi yararsızdır.");
		}
	}
}
