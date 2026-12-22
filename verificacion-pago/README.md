# JLOSIC — Verificación con recibo

Servicio de pago por uso: recibe un contenido (o solo su huella SHA-256), cobra 2.100 sats por Lightning y entrega un recibo firmado con fecha.

El recibo acredita que el servicio recibió esa huella en esa fecha y que el pago consta. No acredita autoría ni veracidad. No se guarda el contenido.

| Ruta | Qué hace |
| --- | --- |
| `POST /verificar` | Responde 402 con la factura y el número de pedido |
| `GET /recibo/{pedido}` | Entrega el recibo firmado cuando el pago consta |
| `POST /verificar` con `Authorization: L402 {pedido}:{preimagen}` | Lo mismo, para clientes L402 |
| `POST /comprobar` | Comprueba gratis la firma de un recibo |
| `GET /clave` | Clave pública Ed25519 |

Con cabecera `application/json` hay que enviar `{"sha256":"…"}`. Los datos vacíos o el JSON sin huella se rechazan con 400, sin emitir factura.

Un pago vale para un pedido. Volver a pedirlo devuelve el mismo recibo, no otro. El identificador `macaroon` es un número de pedido opaco, no un macaroon con restricciones.

Probar (no mueve dinero): `npm ci` en la raíz y, en esta carpeta, `npx wrangler types`, `npx tsc --noEmit` y `node --experimental-strip-types --test test/*.mjs`. Las pruebas crean una clave de firma efímera y un simulador local de cobro. `worker-configuration.d.ts` se genera con Wrangler y no se conserva en Git.

Publicar: `wrangler deploy`, con el secreto `CLAVE_FIRMA` (clave privada Ed25519 en JWK). Si se pierde o cambia, los recibos anteriores dejan de poder comprobarse.
