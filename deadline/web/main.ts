// DeadLine: brauzer versiyası.
// Açarlar yalnız bu brauzerdə yaranır və parolla şifrələnmiş saxlanılır. Server yalnız şifrəli məlumat görür.
// Bütün mətnlər textContent ilə yazılır (HTML kimi işlənmir).

import { type ChatEvent, ChatClient } from "./client.ts";
import {
	type Contact,
	createIdentity,
	type Identity,
	loadCard,
	MAX_TEXT,
	MIN_PASSPHRASE,
	ProtocolError,
	type StoredIdentity,
	unlockIdentity,
	webCryptoSupported,
} from "./crypto.ts";
import { playIntro } from "./intro.ts";
import "./style.css";

const IDENTITY_KEY = "deadline.identity";
const CONTACTS_KEY = "deadline.contacts";
const MAX_CARD_BYTES = 64 * 1024;

interface Entry {
	contact: Contact;
	verified: boolean;
}

interface Msg {
	mine: boolean;
	text: string;
	ts: number;
}

const state = {
	me: null as Identity | null,
	contacts: new Map<string, Entry>(),
	client: null as ChatClient | null,
	selected: null as string | null,
	history: new Map<string, Msg[]>(),
	wire: new Map<string, string[]>(),
	codes: new Map<string, string>(),
	unsaved: 0,
	tab: "chat" as "chat" | "contacts",
	sideHidden: false,
	wireShown: false,
	banner: null as { text: string; tone: "muted" | "warn" | "danger" | "ok" } | null,
};

// ---------------- DOM köməkçiləri ----------------

type Child = Node | string | null | undefined | false;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...children: Child[]) {
	const node = document.createElement(tag);
	for (const [k, v] of Object.entries(props)) {
		if (v === undefined || v === null || v === false) continue;
		if (k === "class") node.className = String(v);
		else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v as EventListener);
		else if (k in node && k !== "list") (node as unknown as Record<string, unknown>)[k] = v;
		else node.setAttribute(k, String(v));
	}
	for (const c of children) if (c !== null && c !== undefined && c !== false) node.append(c);
	return node;
}

const app = document.getElementById("app")!;
const wsUrl = () => `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`;
const fmtTime = (ts: number) => {
	const d = new Date(ts * 1000);
	const today = new Date().toDateString() === d.toDateString();
	return d.toLocaleString("az-AZ", today ? { hour: "2-digit", minute: "2-digit" } : { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
};

function download(name: string, text: string, type: string) {
	const url = URL.createObjectURL(new Blob([text], { type }));
	const a = el("a", { href: url, download: name });
	document.body.append(a);
	a.click();
	a.remove();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** Sadə modal pəncərə. Seçilən düymənin dəyərini qaytarır. */
function ask(title: string, body: (string | Node)[], buttons: { label: string; value: string; kind?: "primary" | "danger" }[]) {
	return new Promise<string>((resolve) => {
		const dialog = el("dialog", { class: "modal" });
		const done = (v: string) => {
			dialog.close();
			dialog.remove();
			resolve(v);
		};
		dialog.append(
			el("h3", {}, title),
			...body.map((b) => (typeof b === "string" ? el("p", {}, b) : b)),
			el("div", { class: "modal-actions" }, ...buttons.map((b) => el("button", { class: `btn ${b.kind ?? ""}`, type: "button", onclick: () => done(b.value) }, b.label))),
		);
		dialog.addEventListener("cancel", (e) => {
			e.preventDefault();
			done("cancel");
		});
		document.body.append(dialog);
		dialog.showModal();
	});
}

// ---------------- saxlama ----------------

function storedIdentity(): StoredIdentity | null {
	try {
		return JSON.parse(localStorage.getItem(IDENTITY_KEY) ?? "null");
	} catch {
		return null;
	}
}

async function loadContacts() {
	state.contacts.clear();
	let list: { card: unknown; verified: boolean }[] = [];
	try {
		list = JSON.parse(localStorage.getItem(CONTACTS_KEY) ?? "[]");
	} catch {
		list = [];
	}
	for (const item of list) {
		try {
			const contact = await loadCard(item.card);
			state.contacts.set(contact.id, { contact, verified: item.verified === true });
		} catch {
			// zədələnmiş kart atılır
		}
	}
}

function saveContacts() {
	const list = [...state.contacts.values()].map((e) => ({ card: e.contact.card, verified: e.verified }));
	localStorage.setItem(CONTACTS_KEY, JSON.stringify(list));
	state.client?.watch();
}

// ---------------- giriş ekranı ----------------

async function renderGate(error = "") {
	app.replaceChildren();
	const card = el("div", { class: "gate" });
	app.append(el("main", { class: "gate-wrap" }, card));
	card.append(el("div", { class: "brand" }, "deadline"), el("p", { class: "sub" }, "Uçdan-uca şifrəli söhbət · DeadLine"));
	playIntro(card);

	if (!(await webCryptoSupported())) {
		card.append(el("p", { class: "danger" }, "Bu brauzer Ed25519/X25519 dəstəkləmir. Chrome, Edge, Firefox və ya Safari-nin yeni versiyasını istifadə et."));
		return;
	}
	const err = el("p", { class: "danger", role: "alert" }, error);
	const stored = storedIdentity();
	if (stored) {
		const pass = el("input", { type: "password", placeholder: "Parol", autocomplete: "current-password" });
		const btn = el("button", { class: "btn primary wide", type: "submit" }, "Aç");
		const form = el("form", {}, el("p", { class: "muted" }, `${stored.name} · açarlar bu brauzerdədir`), pass, err, btn);
		form.addEventListener("submit", async (e) => {
			e.preventDefault();
			btn.disabled = true;
			btn.textContent = "Açılır…";
			try {
				state.me = await unlockIdentity(stored, pass.value);
				pass.value = "";
				await loadContacts();
				renderMain();
			} catch (x) {
				err.textContent = x instanceof ProtocolError ? x.message : "Açarlar açıla bilmədi.";
				btn.disabled = false;
				btn.textContent = "Aç";
				pass.value = "";
			}
		});
		const reset = el(
			"button",
			{
				class: "link",
				type: "button",
				onclick: async () => {
					const v = await ask(
						"Bu brauzerdəki açarları sil?",
						["Açarlar və kontaktlar bu brauzerdən silinəcək. Bu geri qaytarıla bilməz və kontaktların sənə yeni kartla yenidən əlavə etməli olacaq."],
						[
							{ label: "Ləğv et", value: "cancel" },
							{ label: "Sil", value: "delete", kind: "danger" },
						],
					);
					if (v === "delete") {
						localStorage.removeItem(IDENTITY_KEY);
						localStorage.removeItem(CONTACTS_KEY);
						renderGate();
					}
				},
			},
			"Başqa açarla başla",
		);
		card.append(form, reset);
		pass.focus();
		return;
	}

	const name = el("input", { type: "text", placeholder: "Adın (kontaktların səni belə görəcək)", maxLength: 80, autocomplete: "nickname" });
	const p1 = el("input", { type: "password", placeholder: `Parol (ən azı ${MIN_PASSPHRASE} simvol)`, autocomplete: "new-password" });
	const p2 = el("input", { type: "password", placeholder: "Parolu təkrarla", autocomplete: "new-password" });
	const btn = el("button", { class: "btn primary wide", type: "submit" }, "Açarları yarat");
	const form = el(
		"form",
		{},
		el("p", { class: "muted" }, "Açarlar (RSA-3072, Ed25519, X25519) yalnız bu brauzerdə yaranır və serverə göndərilmir."),
		name,
		p1,
		p2,
		el("p", { class: "warn small" }, "Parol unudulsa, açarları bərpa etmək mümkün deyil."),
		err,
		btn,
	);
	form.addEventListener("submit", async (e) => {
		e.preventDefault();
		if (!name.value.trim()) return void (err.textContent = "Ad daxil et.");
		if (p1.value.length < MIN_PASSPHRASE) return void (err.textContent = `Parol ən azı ${MIN_PASSPHRASE} simvol olmalıdır.`);
		if (p1.value !== p2.value) return void (err.textContent = "Parollar eyni deyil.");
		btn.disabled = true;
		btn.textContent = "Açarlar yaradılır…";
		try {
			const { stored: s, identity } = await createIdentity(name.value, p1.value);
			localStorage.setItem(IDENTITY_KEY, JSON.stringify(s));
			p1.value = p2.value = "";
			state.me = identity;
			await loadContacts();
			renderMain();
		} catch (x) {
			err.textContent = x instanceof ProtocolError ? x.message : "Açarlar yaradıla bilmədi.";
			btn.disabled = false;
			btn.textContent = "Açarları yarat";
		}
	});
	card.append(form);
	name.focus();
}

// ---------------- əsas ekran ----------------

const refs = {} as {
	status: HTMLElement;
	connect: HTMLButtonElement;
	list: HTMLElement;
	wire: HTMLElement;
	title: HTMLElement;
	banner: HTMLElement;
	bubbles: HTMLElement;
	input: HTMLTextAreaElement;
	view: HTMLElement;
	chat: HTMLElement;
	tabs: HTMLElement;
};

function renderMain() {
	const me = state.me!;
	app.replaceChildren();
	refs.status = el("span", { class: "status" }, "● Oflayn");
	refs.connect = el("button", { class: "btn primary", type: "button", onclick: toggleConnection }, "Qoşul");
	const header = el(
		"header",
		{ class: "top" },
		el("div", {}, el("div", { class: "brand" }, "deadline"), el("div", { class: "mono muted small" }, `${me.name} · barmaq izi ${me.contact.fingerprint}`)),
		el("div", { class: "top-actions" }, refs.status, refs.connect, el("button", { class: "btn", type: "button", onclick: lock }, "Kilidlə")),
	);
	refs.tabs = el("nav", { class: "tabs" });
	refs.view = el("div", { class: "view" });
	app.append(header, refs.tabs, refs.view);
	renderTabs();
	renderView();
	connect();
}

function renderTabs() {
	refs.tabs.replaceChildren(
		...(["chat", "contacts"] as const).map((t) =>
			el(
				"button",
				{ type: "button", class: state.tab === t ? "tab active" : "tab", onclick: () => ((state.tab = t), renderTabs(), renderView()) },
				t === "chat" ? "Söhbət" : "Kontaktlar",
			),
		),
	);
}

function renderView() {
	refs.view.replaceChildren(state.tab === "chat" ? buildChat() : buildContacts());
	if (state.tab === "chat") {
		renderContactList();
		renderConversation();
	}
}

function buildChat() {
	refs.list = el("div", { class: "contact-list" });
	refs.wire = el("div", { class: "wire", role: "log", "aria-live": "off" });
	refs.title = el("h2", {}, "Sənin gördüyün");
	refs.banner = el("p", { class: "banner" });
	refs.bubbles = el("div", { class: "bubbles", role: "log", "aria-live": "polite" });
	refs.input = el("textarea", { rows: 1, placeholder: "Mesaj yaz…", maxLength: MAX_TEXT });
	refs.input.addEventListener("keydown", (e) => {
		if (e.key === "Enter" && !e.shiftKey) {
			e.preventDefault();
			sendMessage();
		}
	});
	const sideBtn = el("button", { class: "btn small side-toggle", type: "button" }, state.sideHidden ? "Yan paneli göstər" : "Yan paneli gizlət");
	const wireBtn = el("button", { class: "btn small mobile-only", type: "button" }, "Şəbəkəni göstər");
	const wireBack = el("button", { class: "btn small mobile-only", type: "button" }, "Söhbətə qayıt");
	const net = el(
		"section",
		{ class: "panel net" },
		el("div", { class: "panel-head" }, el("h2", {}, "Şəbəkədə görünən"), sideBtn, wireBack),
		el("p", { class: "muted small" }, "Serverin və trafiki dinləyən hər kəsin gördüyü budur. Açıq mətn şəbəkəyə çıxmır."),
		refs.wire,
	);
	const side = el(
		"section",
		{ class: "panel side" },
		el("div", { class: "panel-head" }, refs.title, wireBtn, el("button", { class: "btn small", type: "button", onclick: saveHistory }, "Keçmişi yüklə")),
		refs.banner,
		refs.bubbles,
		el("div", { class: "composer" }, refs.input, el("button", { class: "btn primary", type: "button", onclick: sendMessage }, "Göndər")),
	);
	refs.chat = el("div", { class: "chat" }, el("aside", { class: "panel contacts" }, el("h2", {}, "Kontaktlar"), refs.list), net, side);
	const applyLayout = () => {
		refs.chat.classList.toggle("side-hidden", state.sideHidden);
		refs.chat.classList.toggle("wire-shown", state.wireShown);
		sideBtn.textContent = state.sideHidden ? "Yan paneli göstər" : "Yan paneli gizlət";
		wireBtn.textContent = state.wireShown ? "Şəbəkəni gizlət" : "Şəbəkəni göstər";
	};
	sideBtn.onclick = () => ((state.sideHidden = !state.sideHidden), applyLayout());
	wireBtn.onclick = () => ((state.wireShown = !state.wireShown), applyLayout());
	wireBack.onclick = () => ((state.wireShown = false), applyLayout());
	applyLayout();
	return refs.chat;
}

function renderContactList() {
	if (!refs.list?.isConnected) return;
	const entries = [...state.contacts.values()];
	if (!entries.length) {
		refs.list.replaceChildren(
			el("p", { class: "muted small" }, "Kontakt yoxdur. ", el("button", { class: "link", type: "button", onclick: () => ((state.tab = "contacts"), renderTabs(), renderView()) }, "Kart əlavə et")),
		);
		return;
	}
	refs.list.replaceChildren(
		...entries.map(({ contact, verified }) => {
			const online = state.client?.online.has(contact.id);
			return el(
				"button",
				{
					type: "button",
					class: `contact${state.selected === contact.id ? " active" : ""}${online ? " online" : ""}`,
					onclick: () => ((state.selected = contact.id), renderContactList(), renderConversation()),
				},
				el("span", { class: "dot", "aria-label": online ? "onlayn" : "oflayn" }, online ? "●" : "○"),
				el("span", { class: "name" }, contact.card.name),
				el("span", { class: verified ? "ok" : "warn", title: verified ? "Barmaq izi təsdiqlənib" : "Barmaq izi təsdiqlənməyib" }, verified ? "✓" : "!"),
			);
		}),
	);
}

function setBanner(text: string, tone: "muted" | "warn" | "danger" | "ok" = "muted") {
	state.banner = { text, tone };
	if (refs.banner?.isConnected) {
		refs.banner.textContent = text;
		refs.banner.className = `banner ${tone}`;
	}
}

function defaultBanner() {
	const id = state.selected;
	if (!id) return setBanner("Soldan kontakt seç.");
	const entry = state.contacts.get(id)!;
	const lines: string[] = [];
	if (!entry.verified) lines.push("⚠ Barmaq izi təsdiqlənməyib. 'Kontaktlar' bölməsində yoxla.");
	if (state.codes.has(id)) lines.push(`🔒 Şifrəli sessiya · söhbət kodu ${state.codes.get(id)}`);
	else if (state.client?.online.has(id)) lines.push("Şifrəli sessiya qurulur…");
	else lines.push(`${entry.contact.card.name} oflayndır.`);
	setBanner(lines.join("\n"), entry.verified ? "muted" : "warn");
}

function bubble(m: Msg) {
	return el(
		"div",
		{ class: `bubble ${m.mine ? "mine" : "theirs"}` },
		el("div", { class: "text" }, m.text),
		el("div", { class: "meta" }, fmtTime(m.ts) + (m.mine ? "" : " · deşifrə olundu ✓")),
	);
}

function wireLine(line: string) {
	return el("pre", { class: line.includes(" → ") ? "out" : "in" }, line);
}

function renderConversation() {
	if (!refs.bubbles?.isConnected) return;
	const id = state.selected;
	refs.bubbles.replaceChildren();
	refs.wire.replaceChildren();
	if (!id || !state.contacts.has(id)) {
		refs.title.textContent = "Sənin gördüyün";
		return defaultBanner();
	}
	refs.title.textContent = `Sənin gördüyün · ${state.contacts.get(id)!.contact.card.name}`;
	defaultBanner();
	refs.bubbles.append(...(state.history.get(id) ?? []).map(bubble));
	refs.wire.append(...(state.wire.get(id) ?? []).map(wireLine));
	refs.bubbles.scrollTop = refs.bubbles.scrollHeight;
	refs.wire.scrollTop = refs.wire.scrollHeight;
}

function formatWire(direction: "in" | "out", data: Record<string, unknown>) {
	const arrow = direction === "out" ? "→" : "←";
	const label = data.type === "hs1" ? "açar mübadiləsi (hs1)" : data.type === "hs2" ? "açar mübadiləsi (hs2)" : `mesaj #${data.n}`;
	let body = JSON.stringify(data);
	if (body.length > 420) body = body.slice(0, 420) + "…";
	return `${new Date().toLocaleTimeString("az-AZ")} ${arrow} ${label}\n${body}`;
}

// ---------------- qoşulma və hadisələr ----------------

function connect() {
	const me = state.me!;
	// Hər klient yalnız öz hadisələrini göstərir: köhnə (ayrılmış) bağlantının gecikmiş "bağlandı"
	// hadisəsi yeni bağlantını sıradan çıxara bilməz.
	const client = new ChatClient(me, () => [...state.contacts.values()].map((e) => e.contact), wsUrl(), (e) => {
		if (state.client === client) onEvent(e);
	});
	state.client = client;
	refs.connect.textContent = "Ayrıl";
	client.start();
}

function disconnect() {
	const client = state.client;
	state.client = null;
	client?.stop();
	showOffline();
}

function showOffline() {
	refs.status.textContent = "● Oflayn";
	refs.status.className = "status";
	refs.connect.textContent = "Qoşul";
	state.codes.clear();
	renderContactList();
	if (state.selected) defaultBanner();
}

function toggleConnection() {
	if (state.client) disconnect();
	else connect();
}

function onEvent(e: ChatEvent) {
	switch (e.kind) {
		case "status": {
			if (e.state === "offline") {
				state.client = null;
				showOffline();
				break;
			}
			const online = e.state === "online";
			refs.status.textContent = `● ${online ? (location.protocol === "https:" ? "Qoşulub (TLS)" : "Qoşulub") : e.text}`;
			refs.status.className = `status ${online ? "ok" : "warn"}`;
			if (!online) {
				state.codes.clear();
				renderContactList();
				if (state.selected) defaultBanner();
			}
			break;
		}
		case "presence":
			if (!e.online) state.codes.delete(e.id);
			renderContactList();
			if (e.id === state.selected) defaultBanner();
			break;
		case "session":
			state.codes.set(e.id, e.code);
			if (e.id === state.selected) defaultBanner();
			break;
		case "wire": {
			const line = formatWire(e.direction, e.data);
			const list = state.wire.get(e.id) ?? [];
			list.push(line);
			if (list.length > 300) list.shift();
			state.wire.set(e.id, list);
			if (e.id === state.selected && refs.wire?.isConnected) {
				refs.wire.append(wireLine(line));
				refs.wire.scrollTop = refs.wire.scrollHeight;
			}
			break;
		}
		case "message": {
			const m = { mine: e.mine, text: e.text, ts: e.ts };
			const list = state.history.get(e.id) ?? [];
			list.push(m);
			state.history.set(e.id, list);
			state.unsaved++;
			if (!state.selected && !e.mine) {
				state.selected = e.id;
				renderContactList();
				renderConversation();
			} else if (e.id === state.selected && refs.bubbles?.isConnected) {
				refs.bubbles.append(bubble(m));
				refs.bubbles.scrollTop = refs.bubbles.scrollHeight;
			}
			break;
		}
		case "error":
			if (!e.id || e.id === state.selected) setBanner(e.text, "danger");
			break;
	}
}

function sendMessage() {
	const text = refs.input.value.trim();
	if (!text || !state.selected) return;
	if (!state.client?.connected) return setBanner("Əvvəlcə serverə qoşul.", "warn");
	if ([...text].length > MAX_TEXT) return setBanner(`Mesaj çox uzundur (ən çox ${MAX_TEXT} simvol).`, "danger");
	refs.input.value = "";
	state.client.sendText(state.contacts.get(state.selected)!.contact, text);
}

async function saveHistory() {
	const total = [...state.history.values()].reduce((n, l) => n + l.length, 0);
	if (!total) return setBanner("Saxlanılacaq mesaj yoxdur.");
	const v = await ask(
		"Söhbət keçmişini yüklə",
		[`${total} mesaj mətn faylı (.txt) kimi yüklənəcək.`, "Bu fayl şifrəsizdir: kompüterə girən hər kəs onu oxuya bilər. Şifrəli saxlamaq üçün masaüstü DeadLine proqramından istifadə et."],
		[
			{ label: "Ləğv et", value: "cancel" },
			{ label: "Yüklə (.txt)", value: "txt", kind: "primary" },
		],
	);
	if (v !== "txt") return;
	const me = state.me!;
	const lines = [`deadline söhbət keçmişi · ${me.name} · ${new Date().toLocaleString("az-AZ")}`, ""];
	for (const [id, msgs] of state.history) {
		const name = state.contacts.get(id)?.contact.card.name ?? id.slice(0, 8);
		lines.push(`=== ${name} ===`, "");
		for (const m of msgs) lines.push(`[${fmtTime(m.ts)}] ${m.mine ? me.name : name}: ${m.text}`);
		lines.push("");
	}
	download(`sohbet-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.txt`, lines.join("\n"), "text/plain;charset=utf-8");
	state.unsaved = 0;
	setBanner("Söhbət keçmişi yükləndi.", "ok");
}

function lock() {
	const client = state.client;
	state.client = null;
	client?.stop();
	state.me = null;
	state.history.clear();
	state.wire.clear();
	state.codes.clear();
	state.selected = null;
	state.unsaved = 0;
	renderGate();
}

// ---------------- kontaktlar ----------------

function buildContacts() {
	const me = state.me!;
	const myCard = JSON.stringify(me.contact.card, null, 2);
	const copyBtn = el("button", { class: "btn", type: "button" }, "Kartı kopyala");
	copyBtn.onclick = async () => {
		try {
			await navigator.clipboard.writeText(myCard);
			copyBtn.textContent = "Kopyalandı ✓";
		} catch {
			copyBtn.textContent = "Kopyalamaq olmadı";
		}
	};
	const mine = el(
		"section",
		{ class: "panel" },
		el("h2", {}, "Mənim kartım"),
		el("p", { class: "muted small" }, "Kart açıq məlumatdır, onu Telegram, WhatsApp və s. ilə paylaşmaq təhlükəsizdir. Barmaq izini isə kontaktınla telefonda və ya üzbəüz müqayisə et."),
		el("div", { class: "fp" }, me.contact.fingerprint),
		el(
			"div",
			{ class: "row" },
			el("button", { class: "btn primary", type: "button", onclick: () => download(`${me.name}.card.json`, myCard, "application/json") }, "Kartımı yüklə (.json)"),
			copyBtn,
		),
	);

	const paste = el("textarea", { rows: 5, placeholder: "Kontaktın kartını bura yapışdır (JSON)", spellcheck: false });
	const file = el("input", { type: "file", accept: ".json,application/json" });
	const err = el("p", { class: "danger small", role: "alert" });
	file.addEventListener("change", async () => {
		const f = file.files?.[0];
		if (!f) return;
		if (f.size > MAX_CARD_BYTES) return void (err.textContent = "Bu fayl kart üçün çox böyükdür.");
		paste.value = await f.text();
	});
	const add = async () => {
		err.textContent = "";
		const text = paste.value.trim();
		if (!text) return void (err.textContent = "Kartı yapışdır və ya fayl seç.");
		if (text.length > MAX_CARD_BYTES) return void (err.textContent = "Kart çox böyükdür.");
		let contact: Contact;
		try {
			contact = await loadCard(JSON.parse(text));
		} catch (x) {
			return void (err.textContent = x instanceof ProtocolError ? x.message : "Kart oxuna bilmədi (JSON yararsızdır).");
		}
		if (contact.id === me.contact.id) return void (err.textContent = "Bu sənin öz kartındır.");
		const sameName = [...state.contacts.values()].find((e) => e.contact.card.name === contact.card.name && e.contact.id !== contact.id);
		const body: (string | Node)[] = [
			el("p", { class: "strong" }, contact.card.name),
			el("div", { class: "fp" }, contact.fingerprint),
			`Bu kodu ${contact.card.name} ilə telefonda və ya üzbəüz müqayisə et. Eynidirmi?`,
		];
		if (sameName) body.unshift(el("p", { class: "danger" }, `Diqqət: "${contact.card.name}" adlı başqa kontaktın var və açarı FƏRQLİDİR. Kimsə onu təqlid edə bilər.`));
		const v = await ask("Barmaq izini yoxla", body, [
			{ label: "Ləğv et", value: "cancel" },
			{ label: "Hələ yoxlamamışam", value: "later" },
			{ label: "Bəli, eynidir", value: "yes", kind: "primary" },
		]);
		if (v === "cancel") return;
		// eyni kart yenidən əlavə olunanda əvvəlki təsdiq silinmir
		state.contacts.set(contact.id, { contact, verified: v === "yes" || state.contacts.get(contact.id)?.verified === true });
		saveContacts();
		paste.value = "";
		file.value = "";
		renderView();
	};
	const importer = el(
		"section",
		{ class: "panel" },
		el("h2", {}, "Kontakt əlavə et"),
		file,
		paste,
		err,
		el("button", { class: "btn primary", type: "button", onclick: add }, "Əlavə et"),
	);

	const entries = [...state.contacts.values()];
	const list = el(
		"section",
		{ class: "panel" },
		el("h2", {}, "Kontaktlar"),
		entries.length
			? el(
					"div",
					{ class: "cards" },
					...entries.map((e) =>
						el(
							"div",
							{ class: "card-row" },
							el("div", {}, el("div", { class: "strong" }, e.contact.card.name), el("div", { class: "mono muted small" }, e.contact.fingerprint)),
							el("span", { class: e.verified ? "ok small" : "warn small" }, e.verified ? "✓ Təsdiqlənib" : "! Təsdiqlənməyib"),
							!e.verified &&
								el(
									"button",
									{
										class: "btn small primary",
										type: "button",
										onclick: async () => {
											const v = await ask("Barmaq izini təsdiqlə", [el("div", { class: "fp" }, e.contact.fingerprint), `Bu kod ${e.contact.card.name}-ın dediyi ilə eynidirmi?`], [
												{ label: "Xeyr", value: "no" },
												{ label: "Bəli, eynidir", value: "yes", kind: "primary" },
											]);
											if (v === "yes") {
												e.verified = true;
												saveContacts();
												renderView();
											}
										},
									},
									"Təsdiqlə",
								),
							el(
								"button",
								{
									class: "btn small",
									type: "button",
									onclick: async () => {
										const v = await ask("Kontaktı sil", [`${e.contact.card.name} kontaktlardan silinsin?`], [
											{ label: "Ləğv et", value: "cancel" },
											{ label: "Sil", value: "delete", kind: "danger" },
										]);
										if (v !== "delete") return;
										state.contacts.delete(e.contact.id);
										if (state.selected === e.contact.id) state.selected = null;
										saveContacts();
										renderView();
									},
								},
								"Sil",
							),
						),
					),
				)
			: el("p", { class: "muted small" }, "Hələ kontakt yoxdur."),
	);
	return el("div", { class: "contacts-view" }, mine, importer, list);
}

// ---------------- başlanğıc ----------------

// Telefonda brauzer arxa plana keçəndə bağlantı səssizcə ölə bilər: qayıdanda dərhal yoxla
document.addEventListener("visibilitychange", () => {
	if (document.visibilityState === "visible") state.client?.check();
});
window.addEventListener("online", () => state.client?.check());
window.addEventListener("pageshow", () => state.client?.check());

window.addEventListener("beforeunload", (e) => {
	if (state.me && state.unsaved > 0) e.preventDefault(); // brauzer "səhifədən çıxılsın?" soruşur
});

renderGate();
