// Recorrido completo contra el Worker local y un servicio de cobro simulado. No mueve dinero.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import { leerFactura } from "../src/bolt11.ts";

const sha = (d) => createHash("sha256").update(d).digest("hex");
const L = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function bech32(hrp, datos) {
	const pol = (v) => v.reduce((c, x) => {
		const b = c >>> 25;
		c = ((c & 0x1ffffff) << 5) ^ x;
		[0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((g, i) => { if ((b >> i) & 1) c ^= g; });
		return c;
	}, 1);
	const h = [...hrp].map((c) => c.charCodeAt(0));
	const m = pol([...h.map((x) => x >> 5), 0, ...h.map((x) => x & 31), ...datos, 0, 0, 0, 0, 0, 0]) ^ 1;
	return `${hrp}1${[...datos, ...[5, 4, 3, 2, 1, 0].map((i) => (m >>> (5 * i)) & 31)].map((x) => L[x]).join("")}`;
}
function factura(hashHex, hrp = "lnbc21u") {
	const bits = [...Buffer.from(hashHex, "hex")].map((b) => b.toString(2).padStart(8, "0")).join("").padEnd(260, "0");
	return bech32(hrp, [0, 0, 0, 0, 0, 0, 0, 1, 1, 20, ...bits.match(/.{5}/g).map((b) => parseInt(b, 2)), ...Array(104).fill(0)]);
}

const cobros = new Map();
let importe = "lnbc21u", verifyAjeno = false, callbackAjeno = false, caido = false, base, worker, url;
const banco = createServer((q, r) => {
	const u = new URL(q.url, base);
	const out = (d) => r.end(JSON.stringify(d));
	if (caido) { r.statusCode = 500; return r.end(); }
	if (u.pathname === "/ln") return out({ callback: `${callbackAjeno ? base.replace("127.0.0.1", "localhost") : base}/cb` });
	if (u.pathname === "/cb") {
		assert.equal(u.searchParams.get("amount"), "2100000");
		const preimagen = randomBytes(32), hash = sha(preimagen);
		const c = { preimagen: preimagen.toString("hex"), pr: factura(hash, importe), settled: false };
		cobros.set(c.pr, c); cobros.set(hash, c);
		return out({ pr: c.pr, verify: `${verifyAjeno ? "http://ajeno.invalid" : base}/v/${hash}` });
	}
	const c = cobros.get(u.pathname.slice(3));
	out({ settled: c.settled, pr: c.pr });
});

before(async () => {
	await new Promise((ok) => banco.listen(0, "127.0.0.1", ok));
	base = `http://127.0.0.1:${banco.address().port}`;
	const puerto = 20000 + Math.floor(Math.random() * 20000);
	url = `http://127.0.0.1:${puerto}`;
	const env = { ...process.env };
	for (const k of Object.keys(env)) if (/_proxy$/i.test(k)) delete env[k];
	// La prueba genera su propia clave: nunca necesita el secreto del Worker publicado.
	const clavePrueba = generateKeyPairSync("ed25519").privateKey.export({ format: "jwk" });
	worker = spawn("../node_modules/.bin/wrangler", ["dev", "--port", puerto, "--inspector-port", "0", "--var", `LNURL:${base}/ln`, "--var", `CLAVE_FIRMA:${JSON.stringify(clavePrueba)}`, "--persist-to", `.wrangler/prueba-${puerto}`], { env, stdio: "ignore", detached: true });
	for (let i = 0; i < 80; i++) {
		if (await fetch(url).then((r) => r.ok, () => false)) return;
		await new Promise((ok) => setTimeout(ok, 500));
	}
	throw new Error("el Worker no arrancó");
});
after(() => { process.kill(-worker.pid); banco.close(); banco.closeAllConnections(); });

let ip = 0;
const post = (ruta, body, headers = {}) => fetch(url + ruta, { method: "POST", body, headers: { "cf-connecting-ip": `10.0.0.${++ip}`, ...headers } });

test("lee el vector oficial de BOLT 11", () => {
	const v = "lnbc2500u1pvjluezpp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpuaztrnwngzn3kdzw5hydlzf03qdgm2hdq27cqv3agm2awhz5se903vruatfhq77w3ls4evs3ch9zw97j25emudupq63nyw24cg27h2rspfj9srp";
	assert.deepEqual(leerFactura(v), { msats: 250000000n, hash: "0001020304050607080900010203040506070809000102030405060708090102" });
	assert.throws(() => leerFactura(v.slice(0, -1) + "q"));
});

test("cobra, entrega recibo firmado y lo repite sin cambiarlo", async () => {
	const r = await post("/verificar", "hola");
	assert.equal(r.status, 402);
	const p = await r.json();
	assert.equal(p.huella_sha256, sha("hola"));
	assert.match(r.headers.get("www-authenticate"), /^L402 /);
	assert.equal((await fetch(`${url}/recibo/${p.pedido}`)).status, 402);
	cobros.get(p.factura).settled = true;
	const [a, b] = await Promise.all([1, 2].map(() => fetch(`${url}/recibo/${p.pedido}`).then((x) => x.json())));
	assert.deepEqual(a, b);
	assert.equal(a.recibo.huella_sha256, sha("hola"));
	assert.equal(a.huella_recibo, sha(a.firmado));
	assert.equal((await (await post("/comprobar", JSON.stringify(a))).json()).valido, true);
	const falso = { ...a, firmado: a.firmado.replace("2100", "9999") };
	assert.deepEqual(await (await post("/comprobar", JSON.stringify(falso))).json(), { valido: false });
});

test("L402: acepta la preimagen correcta y rechaza la falsa", async () => {
	const h = sha("documento privado");
	const p = await (await post("/verificar", JSON.stringify({ sha256: h }), { "content-type": "application/json" })).json();
	assert.equal(p.huella_sha256, h);
	const con = (x) => post("/verificar", null, { authorization: `L402 ${p.pedido}:${x}` });
	assert.equal((await con("0".repeat(64))).status, 402);
	assert.equal((await con("corta")).status, 401);
	const ok = await con(cobros.get(p.factura).preimagen);
	assert.equal(ok.status, 200);
	assert.equal((await ok.json()).recibo.huella_sha256, h);
});

test("un pago no sirve para otro pedido", async () => {
	const [a, b] = await Promise.all(["a", "b"].map(async (x) => (await post("/verificar", x)).json()));
	const r = await post("/verificar", null, { authorization: `L402 ${b.pedido}:${cobros.get(a.factura).preimagen}` });
	assert.equal(r.status, 402);
});

test("rechaza entradas y facturas incorrectas", async () => {
	assert.equal((await post("/verificar", "")).status, 400);
	assert.equal((await post("/verificar", "{mal", { "content-type": "application/json" })).status, 400);
	assert.equal((await post("/verificar", '{"sha256":"zz"}', { "content-type": "application/json" })).status, 400);
	assert.equal((await post("/verificar", "x".repeat(1_000_001))).status, 413);
	assert.equal((await fetch(`${url}/recibo/${"0".repeat(32)}`)).status, 404);
	assert.equal((await post("/comprobar", "null")).status, 400);
	importe = "lnbc1u"; assert.equal((await post("/verificar", "x")).status, 502); importe = "lnbc21u";
	verifyAjeno = true; assert.equal((await post("/verificar", "x")).status, 502); verifyAjeno = false;
	const antes = cobros.size;
	callbackAjeno = true; assert.equal((await post("/verificar", "x")).status, 502); callbackAjeno = false;
	assert.equal(cobros.size, antes, "no debe pedir factura a otro dominio");
	caido = true; assert.equal((await post("/verificar", "x")).status, 502); caido = false;
});

test("no cobra por datos vacíos o mal enviados", async () => {
	const antes = cobros.size, js = { "content-type": "application/json" };
	for (const h of [js, {}, { "content-type": "application/x-www-form-urlencoded" }])
		for (const c of ["{}", " { } ", "[]", "null", '""', "  \n", '{"sha256":""}', '{"sha256":5}'])
			assert.equal((await post("/verificar", c, h)).status, 400, `${c} ${JSON.stringify(h)}`);
	for (const c of ['{"hash":"x"}', '"texto"', "5"]) assert.equal((await post("/verificar", c, js)).status, 400, c);
	assert.equal(cobros.size, antes, "no debe emitirse ninguna factura");
});

test("acepta la huella sin cabecera JSON y los documentos normales", async () => {
	const h = sha("x");
	const huella = async (c, cab) => { const r = await post("/verificar", c, cab); assert.equal(r.status, 402); return (await r.json()).huella_sha256; };
	assert.equal(await huella(JSON.stringify({ sha256: h.toUpperCase() })), h);
	const largo = JSON.stringify({ texto: "a".repeat(2000) }), binario = Buffer.from([0, 255, 254, 1]);
	for (const c of ["hola", '{"a":1}', "5", largo, binario]) assert.equal(await huella(c, { "content-type": "application/octet-stream" }), sha(c));
});

test("limita las peticiones de una misma IP", async () => {
	const s = [];
	for (let i = 0; i < 12; i++) s.push((await post("/verificar", "x", { "cf-connecting-ip": "10.9.9.9" })).status);
	assert.ok(s.includes(429), s.join());
});
