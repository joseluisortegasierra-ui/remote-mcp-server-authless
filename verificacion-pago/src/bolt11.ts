const LETRAS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const PICO_POR_UNIDAD: Record<string, bigint> = { m: 1_000_000_000n, u: 1_000_000n, n: 1_000n, p: 1n };

function checksumValido(prefijo: string, palabras: number[]): boolean {
	const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
	const codigos = [...prefijo].map((c) => c.charCodeAt(0));
	let c = 1;
	for (const v of [...codigos.map((x) => x >> 5), 0, ...codigos.map((x) => x & 31), ...palabras]) {
		const b = c >>> 25;
		c = ((c & 0x1ffffff) << 5) ^ v;
		for (let i = 0; i < 5; i++) if ((b >> i) & 1) c ^= G[i];
	}
	return c === 1;
}

/** Importe en milisats y hash de pago de una factura Lightning de la red principal. */
export function leerFactura(factura: string): { msats: bigint; hash: string } {
	const pr = factura.toLowerCase();
	const corte = pr.lastIndexOf("1");
	const prefijo = pr.slice(0, corte);
	const importe = /^lnbc(\d+)([munp])$/.exec(prefijo);
	const palabras = [...pr.slice(corte + 1)].map((l) => LETRAS.indexOf(l));
	if (!importe || palabras.includes(-1) || !checksumValido(prefijo, palabras)) throw new Error("factura no válida");
	const datos = palabras.slice(0, -110); // fuera firma (104) y checksum (6)
	for (let i = 7; i + 3 <= datos.length; ) {
		const largo = datos[i + 1] * 32 + datos[i + 2];
		if (datos[i] === 1 && largo === 52) {
			const bits = datos.slice(i + 3, i + 55).map((p) => p.toString(2).padStart(5, "0")).join("");
			const hash = (bits.slice(0, 256).match(/.{8}/g) ?? []).map((b) => parseInt(b, 2).toString(16).padStart(2, "0")).join("");
			// 1 msat = 10 pico-BTC
			return { msats: (BigInt(importe[1]) * PICO_POR_UNIDAD[importe[2]]) / 10n, hash };
		}
		i += 3 + largo;
	}
	throw new Error("factura sin hash de pago");
}
