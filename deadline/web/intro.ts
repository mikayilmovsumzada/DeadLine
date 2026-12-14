// DeadLine: giriş ekranının açılış animasiyası.
// Yalnız görüntüdür: parol sahəsi və düymə animasiyanı gözləmir.
// "Hərəkəti azalt" seçilibsə heç nə oynamır (CSS və JS eyni qaydanı izləyir).
// Variantlar: terminal (standart, sistem-log tipli açılış), scramble (şifrə effekti), lock, card, type.
// Müqayisə üçün yalnız localhost-da ?intro=lock kimi seçmək olar.

export type IntroVariant = "terminal" | "scramble" | "lock" | "card" | "type";

export const INTRO_VARIANTS: readonly IntroVariant[] = ["terminal", "scramble", "lock", "card", "type"];
const DEFAULT_INTRO: IntroVariant = "terminal";

const CIPHER = "abcdefghijklmnopqrstuvwxyz0123456789#$%&*+";
const SCRAMBLE_MS = 900;
const TYPE_MS = 900;

function pickVariant(): IntroVariant {
	if (location.hostname === "localhost") {
		const q = new URLSearchParams(location.search).get("intro");
		if (q && (INTRO_VARIANTS as readonly string[]).includes(q)) return q as IntroVariant;
	}
	return DEFAULT_INTRO;
}

/** Giriş kartında animasiyanı başladır. Heç vaxt gözləmir, heç bir nəticəni bloklamır. */
export function playIntro(gate: HTMLElement): void {
	if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
	const brand = gate.querySelector<HTMLElement>(".brand");
	const sub = gate.querySelector<HTMLElement>(".sub");

	switch (pickVariant()) {
		case "terminal":
			bootSequence();
			break;
		case "scramble":
			if (brand) scramble(brand, brand.textContent ?? "", SCRAMBLE_MS);
			break;
		case "lock":
			if (brand) addLock(brand);
			break;
		case "card":
			gate.classList.add("intro-card");
			break;
		case "type":
			if (sub) typeOut(sub, sub.textContent ?? "", TYPE_MS);
			break;
	}
}

/** Mətn əvvəlcə təsadüfi "şifrə" simvolları ilə görünür, hər hərf öz vaxtında düzgün yerinə oturur. */
function scramble(node: HTMLElement, finalText: string, ms: number): void {
	const n = finalText.length;
	const start = performance.now();
	let last = 0;
	node.setAttribute("aria-label", finalText);
	node.setAttribute("aria-hidden", "true");

	const frame = (now: number) => {
		const t = (now - start) / ms;
		if (t >= 1) {
			node.textContent = finalText;
			node.removeAttribute("aria-hidden");
			return;
		}
		// ~22 kadr/saniyə: təsadüfi simvollar çox sürətlə dəyişməsin
		if (now - last >= 45) {
			last = now;
			let out = "";
			for (let i = 0; i < n; i++) {
				const lockAt = 0.2 + (i / n) * 0.6; // i-ci hərfin açıldığı an (0..1)
				out += t >= lockAt || finalText[i] === " " ? finalText[i] : CIPHER[Math.floor(Math.random() * CIPHER.length)];
			}
			node.textContent = out;
		}
		requestAnimationFrame(frame);
	};
	requestAnimationFrame(frame);
}

/** Qapalı kilid ikonu əvvəlcə görünür, sonra ilmə qalxır və rəngi yaşıl olur. */
function addLock(brand: HTMLElement): void {
	const NS = "http://www.w3.org/2000/svg";
	const svg = document.createElementNS(NS, "svg");
	svg.setAttribute("viewBox", "0 0 24 24");
	svg.setAttribute("class", "lock");
	svg.setAttribute("aria-hidden", "true");

	const shackle = document.createElementNS(NS, "path");
	shackle.setAttribute("d", "M8 11V7a4 4 0 0 1 8 0v4");
	shackle.setAttribute("class", "shackle");

	const body = document.createElementNS(NS, "rect");
	body.setAttribute("x", "5");
	body.setAttribute("y", "11");
	body.setAttribute("width", "14");
	body.setAttribute("height", "10");
	body.setAttribute("rx", "2");

	svg.append(shackle, body);
	brand.before(svg);
}

/** Mətn hərf-hərf yazılır, sonda kursor silinir. */
function typeOut(node: HTMLElement, finalText: string, ms: number): void {
	const step = Math.max(12, ms / Math.max(1, finalText.length));
	let i = 0;
	node.textContent = "";
	node.classList.add("typing");
	const timer = setInterval(() => {
		i++;
		node.textContent = finalText.slice(0, i);
		if (i >= finalText.length) {
			clearInterval(timer);
			node.classList.remove("typing");
		}
	}, step);
}

const BOOT_LINES: { text: string; tone: "cmd" | "info" | "ok" }[] = [
	{ text: "$ deadline --open", tone: "cmd" },
	{ text: "[SİSTEM] Şifrələmə modulu yüklənir…", tone: "info" },
	{ text: "[KEY] X25519 · Ed25519 · AES-256-GCM  OK", tone: "ok" },
	{ text: "[NET] Server yalnız şifrəli məlumat görür", tone: "info" },
	{ text: "[OK] Giriş hazırdır", tone: "ok" },
];
const BOOT_START_MS = 150;
const BOOT_CHAR_MS = 9;
const BOOT_PAUSE_MS = 90;
const BOOT_HOLD_MS = 250;
const BOOT_FADE_MS = 400;

/**
 * Terminal tipli açılış: pəncərə açılır, sətirlər yazılır, sonra pəncərə solur.
 * Üstü pointer-events: none olduğu üçün parol sahəsi və düymələr dərhal işləyir.
 */
function bootSequence(): void {
	document.querySelector(".boot")?.remove();

	const overlay = document.createElement("div");
	overlay.className = "boot";
	overlay.setAttribute("aria-hidden", "true");

	const win = document.createElement("div");
	win.className = "boot-win";

	const bar = document.createElement("div");
	bar.className = "boot-bar";
	for (const c of ["d-red", "d-warn", "d-ok"]) {
		const dot = document.createElement("span");
		dot.className = `boot-dot ${c}`;
		bar.append(dot);
	}
	const title = document.createElement("span");
	title.className = "boot-title";
	title.textContent = "deadline — terminal";
	bar.append(title);

	const body = document.createElement("div");
	body.className = "boot-body";

	win.append(bar, body);
	overlay.append(win);
	document.body.append(overlay);
	requestAnimationFrame(() => overlay.classList.add("on"));

	const finish = () => {
		overlay.classList.remove("on");
		overlay.classList.add("out");
		setTimeout(() => overlay.remove(), BOOT_FADE_MS);
	};

	const writeLine = (idx: number) => {
		if (idx >= BOOT_LINES.length) {
			setTimeout(finish, BOOT_HOLD_MS);
			return;
		}
		const { text, tone } = BOOT_LINES[idx];
		const row = document.createElement("div");
		row.className = `boot-line ${tone} typing`;
		body.append(row);
		let i = 0;
		const tick = () => {
			row.textContent = text.slice(0, ++i);
			if (i < text.length) {
				setTimeout(tick, BOOT_CHAR_MS);
				return;
			}
			row.classList.remove("typing");
			setTimeout(() => writeLine(idx + 1), BOOT_PAUSE_MS);
		};
		tick();
	};

	setTimeout(() => writeLine(0), BOOT_START_MS);
}
