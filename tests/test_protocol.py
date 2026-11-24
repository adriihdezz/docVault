import base64
import json
import unittest

from common.protocol import decode, encode, make_response

# Lo pruebo asi python -m unittest tests.test_protocol -v


class TestEncodeDecode(unittest.TestCase):
    # Lo que entra por encode sale igual por decode, con todos los tipos de JSON
    def test_ida_y_vuelta(self):
        datos = {
            "usuario": "ana",
            "intentos": 3,
            "ok": True,
            "nada": None,
            "lista": [1, 2, 3],
            "anidado": {"a": 1},
        }
        self.assertEqual(decode(encode(datos)), datos)

    # Los acentos viajan como UTF-8 de verdad y vuelven igual
    def test_ida_y_vuelta_con_acentos(self):
        # ensure_ascii=False: los acentos van como UTF-8
        datos = {"medicamento": "Ibuprofeno", "pauta": "cada 8 horas, después de comer"}
        cifrable = encode(datos)
        self.assertIn("después".encode("utf-8"), cifrable)
        self.assertEqual(decode(cifrable), datos)

    # Un diccionario vacio tambien es un mensaje valido
    def test_ida_y_vuelta_diccionario_vacio(self):
        self.assertEqual(decode(encode({})), {})

    # encode tiene que dar bytes, que es lo que cifra el canal
    def test_encode_devuelve_bytes(self):
        self.assertIsInstance(encode({"a": 1}), bytes)

    # Una firma en base64 va y vuelve sin perder ningun byte
    def test_firma_en_base64(self):
        # Los bytes no caben en JSON: la firma viaja en base64 (seccion 4.5)
        firma = bytes(range(256))
        datos = {"firma": base64.b64encode(firma).decode("ascii")}
        recibido = decode(encode(datos))
        self.assertEqual(base64.b64decode(recibido["firma"]), firma)


class TestEncodeErrores(unittest.TestCase):
    # Si lo que codifico no es un diccionario da ValueError
    def test_no_es_diccionario(self):
        self.assertRaises(ValueError, encode, [1, 2])
        self.assertRaises(ValueError, encode, "hola")
        self.assertRaises(ValueError, encode, 5)
        self.assertRaises(ValueError, encode, None)
        self.assertRaises(ValueError, encode, b"{}")

    # Si meto bytes sin pasarlos a base64 da TypeError
    def test_bytes_sin_base64(self):
        # Olvidarse del base64 tiene que fallar, no mandarse a medias
        self.assertRaises(TypeError, encode, {"firma": b"\x00\x01"})


class TestDecodeErrores(unittest.TestCase):
    # Bytes que no son JSON valido dan ValueError
    def test_no_es_json(self):
        self.assertRaises(ValueError, decode, b"esto no es json")
        self.assertRaises(ValueError, decode, b"{'a': 1}")  # comillas simples
        self.assertRaises(ValueError, decode, b'{"a": 1')  # cortado
        self.assertRaises(ValueError, decode, b"")

    # JSON valido pero que no es un objeto (lista, numero...) da ValueError
    def test_json_que_no_es_objeto(self):
        self.assertRaises(ValueError, decode, b"[1, 2]")
        self.assertRaises(ValueError, decode, b'"hola"')
        self.assertRaises(ValueError, decode, b"5")
        self.assertRaises(ValueError, decode, b"null")
        self.assertRaises(ValueError, decode, b"true")

    # Bytes que no son UTF-8 dan ValueError
    def test_no_es_utf8(self):
        # UnicodeDecodeError hereda de ValueError
        self.assertRaises(ValueError, decode, b"\xff\xfe\x00")


class TestMakeResponse(unittest.TestCase):
    # Respuesta de exito: ok True, los datos y error None
    def test_respuesta_de_exito(self):
        respuesta = decode(make_response(True, {"rol": "paciente"}))
        self.assertEqual(
            respuesta, {"ok": True, "datos": {"rol": "paciente"}, "error": None}
        )

    # Respuesta de error: ok False, datos None y el mensaje de error
    def test_respuesta_de_error(self):
        mensaje = "usuario o contraseña incorrectos"
        respuesta = decode(make_response(False, None, mensaje))
        self.assertEqual(respuesta, {"ok": False, "datos": None, "error": mensaje})

    # Aunque solo pase ok, salen siempre las tres claves
    def test_siempre_las_tres_claves(self):
        respuesta = decode(make_response(True))
        self.assertEqual(set(respuesta), {"ok", "datos", "error"})

    # make_response devuelve bytes que son JSON valido
    def test_devuelve_bytes_json(self):
        cifrable = make_response(True)
        self.assertIsInstance(cifrable, bytes)
        json.loads(cifrable)  # no lanza


if __name__ == "__main__":
    unittest.main()
