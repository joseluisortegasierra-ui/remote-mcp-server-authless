import json
import unittest
from email.message import Message
from unittest.mock import patch

import verificar_rutas as rutas


class ContratoMallaTest(unittest.TestCase):
    def comprobar(self, ruta, nodos, **campos):
        datos = {"topology": rutas.TOPOLOGIA, "central_dispatcher": False, "nodes": nodos, **campos}
        headers = Message()
        headers["Content-Type"] = "application/json"
        with patch.object(rutas, "obtener", return_value=(200, headers, json.dumps(datos).encode())):
            rutas.comprobar("example.test", ruta, "1", "example.test")

    def test_ambas_rutas_publican_cinco_identidades_distintas(self):
        nombres = ("juridico", "medios_ingresos", "economia_limpieza", "editorial", "corpus_infraestructura")
        for ruta, campo in (("/mesh", "node_id"), ("/.well-known/jlosic-capabilities.json", "id")):
            extra = {"shared_chain": False, "status": "operational"} if ruta == "/mesh" else {}
            nodos = [{campo: nombre} for nombre in nombres]
            self.comprobar(ruta, nodos, **extra)
            for incorrectos in ([nodos[0]] * 5, [*nodos[:4], {campo: "desconocido"}], [*nodos[:4], {}]):
                with self.subTest(ruta=ruta, nodos=incorrectos), self.assertRaises(ValueError):
                    self.comprobar(ruta, incorrectos, **extra)
