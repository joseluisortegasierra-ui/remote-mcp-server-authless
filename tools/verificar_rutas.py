"""Comprueba las rutas públicas declaradas por este Worker. Solo realiza peticiones GET."""
from http.client import HTTPException, HTTPSConnection
import json
from pathlib import Path
import sys
import time

CONFIG = Path(__file__).resolve().parents[1] / "wrangler.jsonc"
TOPOLOGIA = "five_direct_independent_nodes"
NODOS = {"juridico", "medios_ingresos", "economia_limpieza", "editorial", "corpus_infraestructura"}


def obtener(host, ruta):
    conexion = HTTPSConnection(host, timeout=12)
    try:
        conexion.request("GET", ruta, headers={"User-Agent": "JLOSIC-verificador/1.0"})
        with conexion.getresponse() as respuesta:
            cuerpo = respuesta.read(131073)
            if len(cuerpo) > 131072:
                raise ValueError("respuesta superior a 128 KiB")
            return respuesta.status, respuesta.headers, cuerpo
    finally:
        conexion.close()


def comprobar(host, ruta, version, principal):
    estado, cabeceras, cuerpo = obtener(host, ruta)
    if host != principal:
        if estado != 308 or cabeceras.get("Location") != f"https://{principal}/":
            raise ValueError(f"se esperaba una redirección 308 al dominio principal (HTTP {estado})")
        return
    if estado != 200:
        raise ValueError(f"HTTP {estado}")
    if ruta == "/":
        if cabeceras.get_content_type() != "text/html" or "<title>Ahora · JLOSIC</title>" not in cuerpo.decode("utf-8"):
            raise ValueError("la portada no contiene el panel Ahora · JLOSIC")
        return
    if cabeceras.get_content_type() != "application/json":
        raise ValueError("se esperaba application/json")
    datos = json.loads(cuerpo)
    if ruta == "/health":
        if datos.get("ok") is not True or datos.get("version") != version:
            raise ValueError(f"se esperaba el Worker sano con versión {version}")
        return
    nodos = datos.get("nodes")
    campo = "node_id" if ruta == "/mesh" else "id"
    if (datos.get("topology") != TOPOLOGIA or datos.get("central_dispatcher") is not False
            or not isinstance(nodos, list) or len(nodos) != len(NODOS)
            or {nodo.get(campo) for nodo in nodos if isinstance(nodo, dict)} != NODOS):
        raise ValueError("la topología publicada no coincide con los cinco nodos del contrato")
    if ruta == "/mesh" and (datos.get("shared_chain") is not False or datos.get("status") != "operational"):
        raise ValueError("la malla no declara los nodos operativos e independientes")


def main():
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    dominios = [r["pattern"] for r in config["routes"] if r.get("custom_domain")]
    principal = next(d for d in dominios if not d.startswith("www."))
    www = f"www.{principal}"
    if www not in dominios:
        raise ValueError("falta el dominio de redirección en Wrangler")
    pendientes = [(principal, ruta) for ruta in ("/", "/health", "/mesh", "/.well-known/jlosic-capabilities.json")]
    pendientes.append((www, "/"))
    for intento in range(1, 4):
        fallos = []
        for host, ruta in pendientes:
            try:
                comprobar(host, ruta, config["vars"]["MESH_VERSION"], principal)
                print(f"OK https://{host}{ruta}")
            except (OSError, HTTPException, ValueError, TypeError, AttributeError) as error:
                print(f"Intento {intento}: https://{host}{ruta} — {error}", file=sys.stderr)
                fallos.append((host, ruta))
        if not fallos:
            return 0
        pendientes = fallos
        if intento < 3:
            time.sleep(10)
    return 1


if __name__ == "__main__":
    sys.exit(main())
