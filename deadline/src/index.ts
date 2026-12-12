// deadline: PY-Encrypt üçün rele server (/ws) və brauzer versiyası (statik fayllar).

import { env } from "cloudflare:workers";

export { Relay } from "./relay.ts";

const CSP = [
	"default-src 'none'",
	"script-src 'self'",
	// Vite dev serveri stilləri inline əlavə edir; canlı versiyada yalnız 'self'
	import.meta.env.DEV ? "style-src 'self' 'unsafe-inline'" : "style-src 'self'",
	"img-src 'self' data:",
	"font-src 'self'",
	"connect-src 'self'",
	"manifest-src 'self'",
	"base-uri 'none'",
	"form-action 'none'",
	"frame-ancestors 'none'",
].join("; ");

function secure(res: Response): Response {
	const out = new Response(res.body, res);
	const h = out.headers;
	h.set("Content-Security-Policy", CSP);
	h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
	h.set("X-Content-Type-Options", "nosniff");
	h.set("X-Frame-Options", "DENY");
	h.set("Referrer-Policy", "no-referrer");
	h.set("Cross-Origin-Opener-Policy", "same-origin");
	h.set("Cross-Origin-Resource-Policy", "same-origin");
	h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
	return out;
}

function sameOrigin(request: Request, url: URL): boolean {
	const origin = request.headers.get("Origin");
	if (!origin) return true; // masaüstü proqram Origin göndərmir
	try {
		return new URL(origin).host === url.host;
	} catch {
		return false;
	}
}

export default {
	async fetch(request: Request, _env: unknown, ctx: ExecutionContext): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname === "/ws") {
			if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
				return secure(new Response("Bu ünvan yalnız WebSocket üçündür.", { status: 426 }));
			}
			if (!sameOrigin(request, url)) return new Response("Forbidden", { status: 403 });
			const relay = (ctx.exports as unknown as { Relay: DurableObjectNamespace }).Relay;
			return relay.get(relay.idFromName("main")).fetch(request);
		}
		return secure(await env.ASSETS.fetch(request));
	},
};
