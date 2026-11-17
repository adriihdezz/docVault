import hashlib
import hmac
import secrets
import unittest

from crypto_core import hashing
from crypto_core.hashing import (
    derive_key_from_password,
    generate_salt,
    hmac_sha256,
    verify_hmac,
    verify_password,
)

# Parámetros bajos SOLO para los tests de Argon2id, para que no tarden
# El código de server/, client/ y ca/ usa siempre los valores por defecto.
PARAMS_TEST = {"iterations": 1, "memory_cost": 1024, "lanes": 1}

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
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        )
        self.assertEqual(hmac_sha256(key, message), expected)

    def test_rfc4231_caso_2(self):
        key = b"Jefe"
        message = b"what do ya want for nothing?"
        expected = bytes.fromhex(
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        )
        self.assertEqual(hmac_sha256(key, message), expected)

    def test_rfc4231_caso_6(self):
        # Clave de 131 bytes, mas larga que el bloque
        key = b"\xaa" * 131
        message = b"Test Using Larger Than Block-Size Key - Hash Key First"
        expected = bytes.fromhex(
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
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
        self.assertNotEqual(hmac_sha256(self.key, mensaje_cambiado), self.tag)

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


class TestArgon2id(unittest.TestCase):
    def setUp(self):
        self.password = "hola1234"
        self.salt = hashing.generate_salt()
        # Parametros bajos para que los tests no tarden
        self.params = PARAMS_TEST

    # --- Positivos: lo que debe funcionar ---

    # Con la misma password y la misma sal, Argon2id es determinista: sale siempre el mismo hash
    def test_misma_password_mismo_hash(self):
        hash_1 = hashing.derive_key_from_password(
            self.password, self.salt, **self.params
        )
        hash_2 = hashing.derive_key_from_password(
            self.password, self.salt, **self.params
        )

        self.assertEqual(hash_1, hash_2)

    # Passwords con distinta longitud dan la misma longitud de hash
    def test_longitud_hash(self):
        hash_1 = hashing.derive_key_from_password(
            self.password, self.salt, **self.params
        )
        hash_2 = hashing.derive_key_from_password(
            "123456789-123456789-123456789-123456789", self.salt, **self.params
        )

        self.assertEqual(len(hash_1), len(hash_2))

    # Si meto la password correcta, el hash debe coincidir con el que esta almacenado
    def test_verify_password_correcta(self):
        # Suponemos que la password correcta es : "hola1234"
        hash_esperado = hashing.derive_key_from_password(
            self.password, self.salt, **self.params
        )
        resultado = hashing.verify_password(
            self.password, self.salt, hash_esperado, **self.params
        )

        self.assertTrue(resultado)

    # La sal siempre tiene que ser de longitud fija
    def test_generate_salt_longitud(self):
        sal_1 = self.salt
        sal_2 = hashing.generate_salt()

        self.assertEqual(len(sal_1), len(sal_2))

    # Las sales no se pueden repetir, si no dos usuarios compartirian hash con la misma password
    def test_generate_salt_aleatoria(self):
        # Con 16 bytes, hay 2 elevado a 16*8 valores posibles, pruebo con 500
        salts = []
        for i in range(500):
            salt = hashing.generate_salt()
            salts.append(salt)

        contador_salts_distintas = len(set(salts))
        self.assertEqual(len(salts), contador_salts_distintas)

    # --- Negativos: lo que debe dar distinto o False ---

    # Con la misma salt, si cambio la password el hash tiene que cambiar
    def test_distintas_password_distintos_hashes(self):
        hash_1 = hashing.derive_key_from_password(
            self.password, self.salt, **self.params
        )
        hash_2 = hashing.derive_key_from_password(
            "adios", self.salt, **self.params
        )

        self.assertNotEqual(hash_1, hash_2)

    # Con la misma password, si cambio la salt el hash tiene que cambiar
    def test_distinta_sal_distinto_hash(self):
        salt_1 = self.salt
        salt_2 = generate_salt()
        hash_1 = hashing.derive_key_from_password(
            self.password, salt_1, **self.params
        )
        hash_2 = hashing.derive_key_from_password(
            self.password, salt_2, **self.params
        )

        self.assertNotEqual(hash_1, hash_2)

    # Si cambio los parametros de Argon2id (iteraciones, memoria...), el hash tiene que cambiar
    def test_parametros_cambian_hash(self):
        # Segundo juego de parametros bajos: solo cambio las iteraciones respecto a PARAMS_TEST
        otros_params = {**self.params, "iterations": 2}

        hash_1 = hashing.derive_key_from_password(
            self.password, self.salt, **self.params
        )
        hash_2 = hashing.derive_key_from_password(
            self.password, self.salt, **otros_params
        )

        # Misma password y misma sal, pero distintos parametros: el hash tiene que ser distinto
        self.assertNotEqual(hash_1, hash_2)

        # Y si verifico con parametros distintos a los que se uso para crearlo, tampoco coincide
        self.assertFalse(
            hashing.verify_password(self.password, self.salt, hash_1, **otros_params)
        )
        self.assertTrue(
            hashing.verify_password(self.password, self.salt, hash_1, **self.params)
        )

    # Si meto una password que no es la correcta, verify tiene que devolver False
    def test_verify_password_incorrecta(self):
        password_buena = self.password
        password_mala = "hola"
        hash_bueno = derive_key_from_password(
            password_buena, self.salt, **self.params
        )
        resultado = verify_password(
            password_mala, self.salt, hash_bueno, **self.params
        )

        self.assertFalse(resultado)

    # Con la password correcta pero con otra salt, el hash no coincide y verify devuelve False
    def test_verify_sal_incorrecta(self):
        salt_buena = self.salt
        salt_mala = generate_salt()
        hash_esperado = derive_key_from_password(
            self.password, salt_buena, **self.params
        )
        resultado = verify_password(
            self.password, salt_mala, hash_esperado, **self.params
        )

        self.assertFalse(resultado)

    # Si alguien toca el hash almacenado, aunque sea un bit, verify tiene que devolver False
    def test_verify_hash_modificado(self):
        hash_esperado = derive_key_from_password(
            self.password, self.salt, **self.params
        )

        # Cambio el ultimo bit
        # Paso a bytearray porque bytes no se puede modificar, y despues vuelvo a bytes
        hash_modificable = bytearray(hash_esperado)
        hash_modificable[-1] ^= 0x01
        hash_modificadoo = bytes(hash_modificable)
        resultado = verify_password(
            self.password, self.salt, hash_modificadoo, **self.params
        )

        self.assertFalse(resultado)


if __name__ == "__main__":
    unittest.main()
