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

    # Caso invalido (el tag valido de un mensaje no sirve para otro mensaje)
    def test_tag_de_otro_mensaje(self):
        otro_mensaje = "otra entrada del log".encode()

        # Control: con su propio mensaje el tag si vale
        self.assertTrue(verify_hmac(self.key, self.message, self.tag))

        # Con otro mensaje no
        self.assertFalse(verify_hmac(self.key, otro_mensaje, self.tag))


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
        hash_2 = hashing.derive_key_from_password("adios", self.salt, **self.params)

        self.assertNotEqual(hash_1, hash_2)

    # Con la misma password, si cambio la salt el hash tiene que cambiar
    def test_distinta_sal_distinto_hash(self):
        salt_1 = self.salt
        salt_2 = generate_salt()
        hash_1 = hashing.derive_key_from_password(self.password, salt_1, **self.params)
        hash_2 = hashing.derive_key_from_password(self.password, salt_2, **self.params)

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
        hash_bueno = derive_key_from_password(password_buena, self.salt, **self.params)
        resultado = verify_password(password_mala, self.salt, hash_bueno, **self.params)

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

    # (Revision cruzada de Adrián) Test negativo nuevo: hash almacenado truncado.
    # Si la base de datos devuelve un hash corrupto (columna truncada, migracion
    # a medias...), con 31 bytes ya no puede ser igual a la derivacion de 32 y
    # verify tiene que denegar el acceso (False), sin lanzar excepciones.
    def test_verify_hash_truncado(self):
        hash_esperado = hashing.derive_key_from_password(
            self.password, self.salt, **self.params
        )

        # Control: con el hash completo la password correcta si verifica
        self.assertTrue(
            hashing.verify_password(
                self.password, self.salt, hash_esperado, **self.params
            )
        )

        # Le quito el ultimo byte: 31 en vez de 32
        hash_truncado = hash_esperado[:-1]
        self.assertEqual(len(hash_truncado), 31)

        # Fallo seguro: no verifica y no casca aunque la password sea la buena
        self.assertFalse(
            hashing.verify_password(
                self.password, self.salt, hash_truncado, **self.params
            )
        )


class TestCadenaLog(unittest.TestCase):
    # Pruebas del log encadenado (§4.4).
    # Cada entrada del log es id || fecha || usuario || evento; aqui uso
    # bytes fijos porque chain_hmac solo ve la entrada ya montada

    @staticmethod
    def _build_chain(key: bytes, entradas: list[bytes]) -> list[tuple[bytes, bytes]]:
        # Construye una cadena correcta: cada hmac cuelga del anterior,
        # y la primera entrada cuelga del genesis (32 bytes a cero)
        previous = hashing.GENESIS_HMAC
        cadena = []
        for entrada in entradas:
            tag = hashing.chain_hmac(key, entrada, previous)
            cadena.append((entrada, tag))
            previous = tag
        return cadena

    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.entradas = [
            b"1|2026-11-18T10:00|ana|alta_farmaceutico",
            b"2|2026-11-18T10:05|ana|alta_medico",
            b"3|2026-11-18T10:10|pablo|login",
        ]

    # --- Positivos: lo que debe funcionar ---

    # La primera entrada usa 32 bytes a cero como "hmac anterior"
    def test_primera_entrada_usa_genesis(self):
        tag = hashing.chain_hmac(self.key, self.entradas[0], hashing.GENESIS_HMAC)
        tag_esperado = hashing.chain_hmac(self.key, self.entradas[0], b"\x00" * 32)
        self.assertEqual(tag, tag_esperado)

    # La misma cadena siempre verifica: la verificacion es determinista
    def test_cadena_correcta(self):
        cadena = self._build_chain(self.key, self.entradas)
        self.assertIsNone(hashing.verify_chain(self.key, cadena))

    # Cada entrada depende del hmac anterior: mismo anterior da mismo tag
    def test_entrada_depende_del_anterior(self):
        genesis = hashing.GENESIS_HMAC
        tag_1 = hashing.chain_hmac(self.key, self.entradas[0], genesis)

        # Con el hmac_1 como anterior, el tag de la segunda entrada es distinto
        tag_2 = hashing.chain_hmac(self.key, self.entradas[1], tag_1)
        self.assertNotEqual(tag_1, tag_2)

        # Y con otro "anterior" cualquiera, el tag de la misma entrada cambia
        otro_anterior = hashing.chain_hmac(self.key, self.entradas[0], tag_1)
        tag_otro = hashing.chain_hmac(self.key, self.entradas[1], otro_anterior)
        self.assertNotEqual(tag_2, tag_otro)

    # Una cadena sin entradas no esta rota
    def test_cadena_vacia(self):
        self.assertIsNone(hashing.verify_chain(self.key, []))

    # --- Negativos: manipulaciones del log ---

    # Cambio un bit de la segunda entrada sin tocar su hmac
    def test_entrada_modificada(self):
        cadena = self._build_chain(self.key, self.entradas)

        entrada = cadena[1][0]
        entrada_modificable = bytearray(entrada)
        entrada_modificable[-1] ^= 0x01
        cadena[1] = (bytes(entrada_modificable), cadena[1][1])

        # La primera entrada sigue bien, la rota es la 1
        self.assertEqual(hashing.verify_chain(self.key, cadena), 1)

    # Borro la entrada del medio: la cadena deja de cuadrar a partir del hueco
    def test_entrada_borrada(self):
        cadena = self._build_chain(self.key, self.entradas)
        cadena.pop(1)
        # La entrada 2 ahora cuelga del hmac_0, y su hmac_2 ya no cuadra
        self.assertEqual(hashing.verify_chain(self.key, cadena), 1)

    # Un atacante inserta una entrada en medio, pero sin la clave no puede
    # recalcular los hmac de la cadena
    def test_entrada_insertada(self):
        cadena = self._build_chain(self.key, self.entradas[:2])

        entrada_atacante = b"99|2026-11-18T10:03|atacante|borrado_receta"
        # El atacante fabrica un hmac como puede: este engancha al genesis,
        # pero en la posicion 1 tendria que enganchar al hmac_0
        tag_falso = hashing.chain_hmac(self.key, entrada_atacante, hashing.GENESIS_HMAC)
        cadena.insert(1, (entrada_atacante, tag_falso))

        self.assertEqual(hashing.verify_chain(self.key, cadena), 1)

    # Intercambio la primera y la ultima: no cuadra desde la primera cambiada
    def test_entradas_intercambiadas(self):
        cadena = self._build_chain(self.key, self.entradas)
        cadena[0], cadena[2] = cadena[2], cadena[0]
        self.assertEqual(hashing.verify_chain(self.key, cadena), 0)

    # Con una clave distinta, toda la cadena deja de verificar desde el principio
    def test_clave_distinta(self):
        cadena = self._build_chain(self.key, self.entradas)
        otra_clave = secrets.token_bytes(32)
        self.assertEqual(hashing.verify_chain(otra_clave, cadena), 0)

    # Caso invalido (la entrada esta intacta pero su hmac guardado esta cambiado)
    def test_hmac_guardado_cambiado(self):
        cadena = self._build_chain(self.key, self.entradas)

        # Paso el hmac de la entrada 1 a bytearray, cambio el primer bit y lo vuelvo a meter
        tag = bytearray(cadena[1][1])
        tag[0] ^= 0x01
        cadena[1] = (cadena[1][0], bytes(tag))

        # La entrada 0 sigue bien, la rota es la 1
        self.assertEqual(hashing.verify_chain(self.key, cadena), 1)


class TestHKDF(unittest.TestCase):
    def setUp(self):
        # Hace de secreto maestro (la salida de Argon2id o de ECDH)
        self.secret = secrets.token_bytes(32)
        self.salt = secrets.token_bytes(16)
        self.info = b"kek"

    # --- Positivos: lo que debe funcionar ---

    # HKDF es determinista: con los mismos datos sale siempre la misma clave,
    # por eso las claves no hace falta guardarlas, se vuelven a derivar
    def test_mismos_datos_misma_clave(self):
        clave_1 = hashing.hkdf_derive(self.secret, self.salt, self.info)
        clave_2 = hashing.hkdf_derive(self.secret, self.salt, self.info)

        self.assertEqual(clave_1, clave_2)

    # Si no pido longitud, la clave mide 32 bytes (256 bits, lo que usa AES-256)
    def test_longitud_por_defecto(self):
        clave = hashing.hkdf_derive(self.secret, self.salt, self.info)

        self.assertEqual(len(clave), 32)

    # La clave mide justo lo que pido: menos de un bloque de SHA-256 (32 bytes),
    # un bloque exacto y mas de un bloque
    def test_longitud_pedida(self):
        for longitud in (16, 32, 64, 100):
            clave = hashing.hkdf_derive(self.secret, self.salt, self.info, longitud)
            self.assertEqual(len(clave), longitud)

    # Con salt=None la libreria usa una sal de ceros, y sigue siendo determinista
    def test_sal_none(self):
        clave_1 = hashing.hkdf_derive(self.secret, None, self.info)
        clave_2 = hashing.hkdf_derive(self.secret, None, self.info)

        self.assertEqual(clave_1, clave_2)

    # --- Negativos: lo que debe dar distinto ---

    # Con el mismo secreto y la misma sal, si cambio el info la clave tiene que
    # cambiar: asi la KEK y la clave del log no son la misma
    def test_info_distinto_otra_clave(self):
        clave_kek = hashing.hkdf_derive(self.secret, self.salt, b"kek")
        clave_log = hashing.hkdf_derive(self.secret, self.salt, b"log")

        self.assertNotEqual(clave_kek, clave_log)

    # Con el mismo secreto y el mismo info, si cambio la sal la clave tiene que cambiar
    def test_sal_distinta_otra_clave(self):
        clave_1 = hashing.hkdf_derive(self.secret, self.salt, self.info)
        clave_2 = hashing.hkdf_derive(self.secret, secrets.token_bytes(16), self.info)

        self.assertNotEqual(clave_1, clave_2)

    # Con la misma sal y el mismo info, si cambio el secreto la clave tiene que cambiar
    def test_secreto_distinto_otra_clave(self):
        clave_1 = hashing.hkdf_derive(self.secret, self.salt, self.info)
        clave_2 = hashing.hkdf_derive(secrets.token_bytes(32), self.salt, self.info)

        self.assertNotEqual(clave_1, clave_2)

    # (Revision cruzada de Adrián) Test negativo nuevo: info vacio.
    # Cada clave de DocVault lleva su etiqueta ("storage-kek", "log-hmac"...)
    # para que dos usos nunca compartan clave. Pero si una llamada se deja la
    # etiqueta vacia, HKDF no se queja: da una clave valida sin mas. Este test
    # fija que la etiqueta vacia tambien es un contexto propio y distinto, asi
    # no existe ninguna "clave por defecto" donde dos usos puedan chocar ni
    # colarse sin darse cuenta
    def test_info_vacio_otra_clave(self):
        clave_etiquetada = hashing.hkdf_derive(self.secret, self.salt, b"kek")
        clave_sin_etiqueta = hashing.hkdf_derive(self.secret, self.salt, b"")

        self.assertNotEqual(clave_etiquetada, clave_sin_etiqueta)

        # Y dos llamadas con la etiqueta vacia dan la misma clave entre ellas:
        # el problema seria justamente que coincidieran con una etiquetada
        clave_sin_etiqueta_2 = hashing.hkdf_derive(self.secret, self.salt, b"")
        self.assertEqual(clave_sin_etiqueta, clave_sin_etiqueta_2)


if __name__ == "__main__":
    unittest.main()
