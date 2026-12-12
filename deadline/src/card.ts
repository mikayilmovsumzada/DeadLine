// PY-Encrypt açıq kartı: yoxlama və relay_id (Python: pyencrypt/keys.py Contact ilə eyni).

export const CARD_FORMAT = "pyencrypt-card-v1";
const enc = new TextEncoder();
type Bytes = Uint8Array<ArrayBuffer>;

export function b64decode(value: unknown): Bytes {
	if (typeof value !== "string" || value.length > 4096 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
		throw new Error("bad base64");
	}
	const bin = atob(value);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

export function b64encode(bytes: Bytes): string {
	let bin = "";
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin);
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

export function hex(bytes: Bytes): string {
	return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function pemToDer(pem: unknown): Bytes {
	if (typeof pem !== "string" || pem.length > 4096) throw new Error("bad pem");
	const m = pem.match(/^-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----\s*$/);
	if (!m) throw new Error("bad pem");
	return b64decode(m[1].replace(/\s+/g, ""));
}

export interface CheckedCard {
	id: string; // relay_id = sha256(kart) hex
	ed: CryptoKey;
}

/** Kartı yoxlayır (format, RSA >= 2048, Ed25519, X25519) və relay_id hesablayır. */
export async function checkCard(card: unknown): Promise<CheckedCard> {
	if (!card || typeof card !== "object") throw new Error("bad card");
	const c = card as Record<string, unknown>;
	if (c.format !== CARD_FORMAT || typeof c.name !== "string") throw new Error("bad card");
	const der = pemToDer(c.rsa);
	const rsa = await crypto.subtle.importKey("spki", der, { name: "RSA-OAEP", hash: "SHA-256" }, true, [
		"encrypt",
	]);
	if (((rsa.algorithm as { modulusLength?: number }).modulusLength ?? 0) < 2048) throw new Error("weak rsa");
	const edRaw = b64decode(c.ed25519);
	const xRaw = b64decode(c.x25519);
	if (edRaw.length !== 32 || xRaw.length !== 32) throw new Error("bad key length");
	const ed = await crypto.subtle.importKey("raw", edRaw, { name: "Ed25519" }, false, ["verify"]);
	const digest = await crypto.subtle.digest("SHA-256", concat(enc.encode("pyencrypt-card-v1\0"), der, edRaw, xRaw));
	return { id: hex(new Uint8Array(digest)), ed };
}
