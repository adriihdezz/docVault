import hashlib
import hmac
import secrets
import unittest

from crypto_core.hashing import hmac_sha256, verify_hmac

# Lo pruebo asi python -m unittest tests.test_hashing -v


class TestHMAC(unittest.TestCase):
    # Casos validos: mi implementacion tiene que dar lo mismo que el modulo
    # hmac de la libreria estandar para claves de cualquier tamano
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.message = "hola".encode()

    def test_coincide_con_modulo_hmac(self):
        expected = hmac.new(self.key, self.message, hashlib.sha256).digest()
        self.assertEqual(hmac_sha256(self.key, self.message), expected)

    def test_coincide_clave_corta(self):
        # Clave mas corta que el bloque de 64 bytes
        key = b"k"
        expected = hmac.new(key, self.message, hashlib.sha256).digest()
        self.assertEqual(hmac_sha256(key, self.message), expected)

    def test_coincide_clave_de_64_bytes(self):
        # Clave exactamente del tamano del bloque: no se resume ni se rellena
        key = secrets.token_bytes(64)
        expected = hmac.new(key, self.message, hashlib.sha256).digest()
        self.assertEqual(hmac_sha256(key, self.message), expected)

    def test_coincide_clave_larga(self):
        # Clave mas larga que el bloque: el RFC 2104 pide resumirla con SHA-256
        key = secrets.token_bytes(131)
        expected = hmac.new(key, self.message, hashlib.sha256).digest()
        self.assertEqual(hmac_sha256(key, self.message), expected)

    def test_coincide_mensaje_vacio(self):
        expected = hmac.new(self.key, b"", hashlib.sha256).digest()
        self.assertEqual(hmac_sha256(self.key, b""), expected)

    def test_tag_mide_32_bytes(self):
        tag = hmac_sha256(self.key, self.message)
        self.assertEqual(len(tag), 32)

    # Vectores de prueba del RFC 4231 (HMAC con SHA-256)
    def test_rfc4231_caso_1(self):
        key = b"\x0b" * 20
        message = b"Hi There"
        expected = bytes.fromhex(
            "b0344c61d8db38535ca8afceaf0bf12b"
            "881dc200c9833da726e9376c2e32cff7"
        )
        self.assertEqual(hmac_sha256(key, message), expected)

    def test_rfc4231_caso_2(self):
        key = b"Jefe"
        message = b"what do ya want for nothing?"
        expected = bytes.fromhex(
            "5bdcc146bf60754e6a042426089575c7"
            "5a003f089d2739839dec58b964ec3843"
        )
        self.assertEqual(hmac_sha256(key, message), expected)

    def test_rfc4231_caso_6(self):
        # Clave de 131 bytes, mas larga que el bloque
        key = b"\xaa" * 131
        message = b"Test Using Larger Than Block-Size Key - Hash Key First"
        expected = bytes.fromhex(
            "60e431591ee0b67f0d8a26aacbf5b77f"
            "8e0bc6213728c5140546040f0ee37f54"
        )
        self.assertEqual(hmac_sha256(key, message), expected)

    def test_verify_hmac_valido(self):
        tag = hmac_sha256(self.key, self.message)
        self.assertTrue(verify_hmac(self.key, self.message, tag))


class TestIntegridad(unittest.TestCase):
    # Casos invalidos: cualquier manipulacion tiene que fallar la verificacion
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.message = "entrada del log".encode()
        self.tag = hmac_sha256(self.key, self.message)

    def test_mensaje_cambiado_1_bit(self):
        # Paso de objeto bytes (inmutable) a bytearray (modificable)
        mensaje_modificable = bytearray(self.message)
        mensaje_modificable[-1] ^= 0x01
        mensaje_cambiado = bytes(mensaje_modificable)
        self.assertFalse(verify_hmac(self.key, mensaje_cambiado, self.tag))
        self.assertNotEqual(
            hmac_sha256(self.key, mensaje_cambiado), self.tag
        )

    def test_clave_distinta(self):
        # Un atacante sin la clave no puede calcular el mismo tag
        otra_clave = secrets.token_bytes(32)
        self.assertFalse(verify_hmac(otra_clave, self.message, self.tag))

    def test_tag_cambiado_1_bit(self):
        tag_modificable = bytearray(self.tag)
        tag_modificable[-1] ^= 0x01
        tag_cambiado = bytes(tag_modificable)
        self.assertFalse(verify_hmac(self.key, self.message, tag_cambiado))

    def test_tag_truncado(self):
        # Un tag de otra longitud no verifica nunca
        self.assertFalse(verify_hmac(self.key, self.message, self.tag[:-1]))

    def test_tag_vacio(self):
        self.assertFalse(verify_hmac(self.key, self.message, b""))


if __name__ == "__main__":
    unittest.main()
