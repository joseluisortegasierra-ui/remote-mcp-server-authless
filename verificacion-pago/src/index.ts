import { DurableObject } from "cloudflare:workers";
import { leerFactura } from "./bolt11";

const SERVICIO = "JLOSIC — Verificación con recibo";
const ALCANCE =
	"Acredita que este servicio recibió esta huella SHA-256 en la fecha indicada y que el pago consta. No acredita la autoría ni la veracidad del contenido.";
const MAX_CUERPO = 1_000_000;

type Pedido_ = { id: string; huella: string; factura: string; hashPago: string; verify: string; sats: number };
type Recibo = {
	servicio: string;
	pedido: string;
	huella_sha256: string;
	fecha_utc: string;
	pago: { red: "lightning"; sats: number; hash_pago: string; confirmado: true };
	alcance: string;
};
type ReciboFirmado = { recibo: Recibo; firmado: string; huella_recibo: string; firma_ed25519: string };

const hex = (b: ArrayBuffer | Uint8Array) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const deHex = (s: string): Uint8Array<ArrayBuffer> => new Uint8Array((s.match(/../g) ?? []).map((p) => parseInt(p, 16)));
const sha256 = async (d: Uint8Array) => hex(await crypto.subtle.digest("SHA-256", d));
const json = (datos: unknown, status = 200, extra: Record<string, string> = {}) =>
	Response.json(datos, {
		status,
		headers: { "cache-control": "no-store", "access-control-allow-origin": "*", "access-control-expose-headers": "WWW-Authenticate", ...extra },
	});

async function traer<T>(url: string): Promise<T> {
	const r = await fetch(url, { signal: AbortSignal.timeout(10_000) });
	if (!r.ok) throw new Error(`HTTP ${r.status} del servicio de cobro`);
	return r.json<T>();
}

async function claves(env: Env) {
	// CLAVE_FIRMA: clave privada Ed25519 en formato JWK
	const jwk = JSON.parse(env.CLAVE_FIRMA) as JsonWebKey;
	const publica = { kty: "OKP", crv: "Ed25519", x: jwk.x } as JsonWebKey;
	return {
		publica,
		firmar: await crypto.subtle.importKey("jwk", { ...publica, d: jwk.d }, "Ed25519", false, ["sign"]),
		verificar: await crypto.subtle.importKey("jwk", publica, "Ed25519", false, ["verify"]),
	};
}

/** Un objeto por pedido: serializa el cobro y conserva el recibo. */
export class Pedido extends DurableObject<Env> {
	async crear(p: Pedido_): Promise<void> {
		await this.ctx.storage.put("pedido", p);
		await this.ctx.storage.setAlarm(Date.now() + 48 * 3600_000);
	}

	async alarm(): Promise<void> {
		// Antes de caducar se comprueba el cobro: quien pagó conserva su recibo aunque no lo haya pedido.
		// Si el servicio de cobro falla, la excepción hace que la alarma se reintente.
		const p = await this.ctx.storage.get<Pedido_>("pedido");
		if (!p || (await this.canjear(p.id, null)).estado !== "ok") await this.ctx.storage.deleteAll();
	}

	async canjear(id: string, preimagen: string | null): Promise<{ estado: "no_existe" | "sin_pagar" } | { estado: "ok"; datos: ReciboFirmado }> {
		const previo = await this.ctx.storage.get<ReciboFirmado>("recibo");
		if (previo) return { estado: "ok", datos: previo };
		const p = await this.ctx.storage.get<Pedido_>("pedido");
		if (!p) return { estado: "no_existe" };

		let pagado = preimagen !== null && (await sha256(deHex(preimagen))) === p.hashPago;
		if (!pagado) {
			const v = await traer<{ settled?: boolean; pr?: string }>(p.verify);
			pagado = v.settled === true && v.pr?.toLowerCase() === p.factura.toLowerCase();
		}
		if (!pagado) return { estado: "sin_pagar" };

		const recibo: Recibo = {
			servicio: SERVICIO,
			pedido: id,
			huella_sha256: p.huella,
			fecha_utc: new Date().toISOString(),
			pago: { red: "lightning", sats: p.sats, hash_pago: p.hashPago, confirmado: true },
			alcance: ALCANCE,
		};
		const firmado = JSON.stringify(recibo);
		const bytes = new TextEncoder().encode(firmado);
		const firma = hex(await crypto.subtle.sign("Ed25519", (await claves(this.env)).firmar, bytes));
		const datos = { recibo, firmado, huella_recibo: await sha256(bytes), firma_ed25519: firma };
		// Dos canjes simultáneos: el primero en guardar manda.
		return this.ctx.storage.transaction(async (tx) => {
			const ya = await tx.get<ReciboFirmado>("recibo");
			if (!ya) await tx.put("recibo", datos);
			return { estado: "ok" as const, datos: ya ?? datos };
		});
	}
}

async function leerCuerpo(req: Request): Promise<Uint8Array<ArrayBuffer> | null> {
	const partes: Uint8Array[] = [];
	let total = 0;
	if (req.body) {
		for await (const trozo of req.body as ReadableStream<Uint8Array>) {
			total += trozo.byteLength;
			if (total > MAX_CUERPO) return null;
			partes.push(trozo);
		}
	}
	const todo = new Uint8Array(total);
	let i = 0;
	for (const p of partes) {
		todo.set(p, i);
		i += p.byteLength;
	}
	return todo;
}

/**
 * Decide si el cuerpo trae una huella o es el propio contenido (huella null).
 * Rechaza antes de cobrar lo que solo daría un recibo inútil: datos vacíos o JSON sin huella.
 */
function leerHuella(cuerpo: Uint8Array, esJson: boolean): { huella: string | null } | { error: string } {
	// Sin cabecera JSON solo se mira si el cuerpo es corto: una huella mal enviada, no un documento.
	if (!esJson && cuerpo.byteLength > 1000) return { huella: null };
	const texto = new TextDecoder().decode(cuerpo).trim();
	if (!texto) return { error: "el contenido está vacío" };
	let d: unknown;
	try {
		d = JSON.parse(texto);
	} catch {
		return esJson ? { error: "JSON no válido" } : { huella: null };
	}
	if (typeof d === "object" && d !== null && "sha256" in d) {
		if (typeof d.sha256 !== "string" || !/^[0-9a-f]{64}$/i.test(d.sha256)) return { error: "sha256 debe tener 64 caracteres hexadecimales" };
		return { huella: d.sha256.toLowerCase() };
	}
	const vacio = d === null || d === "" || (typeof d === "object" && Object.keys(d).length === 0);
	if (esJson || vacio) return { error: 'falta la huella: envía {"sha256":"…"}. Para certificar un archivo JSON, envía su huella' };
	return { huella: null };
}

async function pedir(req: Request, env: Env): Promise<Response> {
	const { success } = await env.LIMITE.limit({ key: req.headers.get("cf-connecting-ip") ?? "local" });
	if (!success) return json({ error: "demasiadas peticiones; espera un minuto" }, 429, { "retry-after": "60" });

	const cuerpo = await leerCuerpo(req);
	if (!cuerpo) return json({ error: "máximo 1 MB; para archivos mayores envía solo la huella: {\"sha256\":\"…\"}" }, 413);
	if (!cuerpo.byteLength) return json({ error: "envía el contenido, o {\"sha256\":\"…\"} si no quieres compartirlo" }, 400);
	const pedida = leerHuella(cuerpo, req.headers.get("content-type")?.includes("application/json") ?? false);
	if ("error" in pedida) return json(pedida, 400);
	const huella = pedida.huella ?? (await sha256(cuerpo));

	const sats = Number(env.PRECIO_SATS);
	const lnurl = await traer<{ callback: string }>(env.LNURL);
	const llamada = new URL(lnurl.callback);
	if (llamada.origin !== new URL(env.LNURL).origin) throw new Error("emisión de factura en otro dominio");
	llamada.searchParams.set("amount", String(sats * 1000));
	const f = await traer<{ pr?: string; verify?: string }>(llamada.href);
	if (!f.pr || !f.verify) throw new Error("el servicio de cobro no devolvió factura comprobable");
	const leida = leerFactura(f.pr);
	if (leida.msats !== BigInt(sats) * 1000n) throw new Error("la factura no coincide con el precio");
	if (new URL(f.verify).origin !== new URL(env.LNURL).origin) throw new Error("comprobación de pago en otro dominio");

	const id = hex(crypto.getRandomValues(new Uint8Array(16)));
	await env.PEDIDOS.getByName(id).crear({ id, huella, factura: f.pr, hashPago: leida.hash, verify: f.verify, sats });
	return json(
		{
			estado: "pago_pendiente",
			pedido: id,
			huella_sha256: huella,
			sats,
			factura: f.pr,
			siguiente: `Paga la factura y llama a GET /recibo/${id}. Guarda ese enlace: es la llave de tu recibo.`,
		},
		402,
		{ "WWW-Authenticate": `L402 macaroon="${id}", invoice="${f.pr}"` },
	);
}

async function recibo(id: string, preimagen: string | null, env: Env): Promise<Response> {
	const r = await env.PEDIDOS.getByName(id).canjear(id, preimagen);
	if (r.estado === "ok") return json(r.datos);
	if (r.estado === "no_existe") return json({ error: "pedido desconocido o caducado" }, 404);
	return json({ estado: "pago_pendiente", pedido: id }, 402);
}

async function comprobar(req: Request, env: Env): Promise<Response> {
	const cuerpo = await leerCuerpo(req);
	let d: { firmado?: unknown; firma_ed25519?: unknown } | null = null;
	try {
		d = cuerpo && JSON.parse(new TextDecoder().decode(cuerpo));
	} catch {}
	if (typeof d?.firmado !== "string" || typeof d.firma_ed25519 !== "string" || !/^[0-9a-f]{128}$/i.test(d.firma_ed25519))
		return json({ error: "envía el recibo completo tal como lo recibiste" }, 400);
	const valido = await crypto.subtle.verify("Ed25519", (await claves(env)).verificar, deHex(d.firma_ed25519), new TextEncoder().encode(d.firmado));
	return json(valido ? { valido, recibo: JSON.parse(d.firmado) } : { valido });
}

export default {
	async fetch(req, env): Promise<Response> {
		const { pathname } = new URL(req.url);
		try {
			if (req.method === "OPTIONS")
				return new Response(null, {
					status: 204,
					headers: { "access-control-allow-origin": "*", "access-control-allow-methods": "GET, POST", "access-control-allow-headers": "authorization, content-type" },
				});
			if (req.method === "GET" && pathname === "/")
				return json({
					servicio: SERVICIO,
					precio_sats: Number(env.PRECIO_SATS),
					alcance: ALCANCE,
					privacidad: "Se guarda la huella, no el contenido.",
					uso: ["POST /verificar → 402 con factura", "GET /recibo/{pedido} → recibo firmado tras el pago", "POST /comprobar → validez de un recibo, gratis", "GET /clave → clave pública"],
				});
			if (req.method === "GET" && pathname === "/clave") return json((await claves(env)).publica);
			if (req.method === "POST" && pathname === "/comprobar") return await comprobar(req, env);
			if (req.method === "POST" && pathname === "/verificar") {
				const auth = req.headers.get("authorization");
				if (!auth) return await pedir(req, env);
				const m = /^L402 ([0-9a-f]{32}):([0-9a-f]{64})$/i.exec(auth);
				return m ? await recibo(m[1].toLowerCase(), m[2], env) : json({ error: "credencial L402 no válida" }, 401);
			}
			const m = /^\/recibo\/([0-9a-f]{32})$/.exec(pathname);
			if (req.method === "GET" && m) return await recibo(m[1], null, env);
			return json({ error: "ruta no encontrada" }, 404);
		} catch (e) {
			console.error(JSON.stringify({ suceso: "error", ruta: pathname.replace(/[0-9a-f]{32}/, "…"), causa: e instanceof Error ? e.message : String(e) }));
			return json({ error: "el cobro no está disponible ahora; inténtalo más tarde" }, 502);
		}
	},
} satisfies ExportedHandler<Env>;
