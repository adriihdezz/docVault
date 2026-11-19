import base64
import json
import os
import sys
import tempfile
import unittest

from cryptography.exceptions import InvalidTag

from crypto_core import symmetric
from crypto_core.asymmetric import generate_private_public_key
from crypto_core.key_manager import (
    load_keystore,
    protect_private_key,
    save_keystore,
    unprotect_private_key,
)

# Parametros bajos SOLO para los tests de Argon2id, para que no tarden
PARAMS_TEST = {"iterations": 1, "memory_cost": 1024, "lanes": 1}

# Lo pruebo asi python -m unittest tests.test_key_manager -v


class TestKeystore(unittest.TestCase):
    def setUp(self):
        # Se ejecuta antes de cada test: prepara datos comunes
        self.private_key, _ = generate_private_public_key()
        self.password = "mi password"
        # Carpeta temporal que se borra sola al terminar cada test
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.path = os.path.join(carpeta.name, "keystore.json")

    # Caso valido (guardo y cargo con la misma password, la clave es la misma)
    def test_ida_y_vuelta(self):
        save_keystore(self.path, self.private_key, self.password, **PARAMS_TEST)
        clave_cargada = load_keystore(self.path, self.password, **PARAMS_TEST)
        self.assertEqual(
            clave_cargada.private_numbers(), self.private_key.private_numbers()
        )

    # Caso valido (si se guarda bien, devuelve True)
    def test_guardar_devuelve_true(self):
        resultado = save_keystore(
            self.path, self.private_key, self.password, **PARAMS_TEST
        )
        self.assertTrue(resultado)

    # Caso invalido (si la carpeta no existe no se puede escribir, devuelve False)
    def test_guardar_devuelve_false(self):
        ruta_mala = os.path.join(os.path.dirname(self.path), "no_existe", "ks.json")
        resultado = save_keystore(
            ruta_mala, self.private_key, self.password, **PARAMS_TEST
        )
        self.assertFalse(resultado)

    # Caso valido (el fichero solo lo puede leer y escribir el dueno, solo en Linux)
    @unittest.skipUnless(sys.platform == "linux", "Solo se prueba en Linux")
    def test_permisos_600(self):
        save_keystore(self.path, self.private_key, self.password, **PARAMS_TEST)
        permisos = os.stat(self.path).st_mode & 0o777
        self.assertEqual(permisos, 0o600)

    # Caso invalido (password incorrecta)
    def test_password_incorrecta(self):
        save_keystore(self.path, self.private_key, self.password, **PARAMS_TEST)
        with self.assertRaises(InvalidTag):
            load_keystore(self.path, "otra password", **PARAMS_TEST)

    # Caso invalido (si alguien toca un byte del fichero, el tag lo detecta)
    def test_byte_del_fichero_cambiado(self):
        save_keystore(self.path, self.private_key, self.password, **PARAMS_TEST)

        with open(self.path, "r") as f:
            datos = json.load(f)

        # Paso de base64 a bytearray, cambio el ultimo bit y lo vuelvo a guardar
        cifrado = bytearray(base64.b64decode(datos["cifrado"]))
        cifrado[-1] ^= 0x01
        datos["cifrado"] = base64.b64encode(bytes(cifrado)).decode("ascii")

        with open(self.path, "w") as f:
            json.dump(datos, f)

        with self.assertRaises(InvalidTag):
            load_keystore(self.path, self.password, **PARAMS_TEST)

    # (Revision cruzada de Adrián) Test negativo nuevo: sal del fichero cambiada.
    # El keystore guarda tres campos (sal, nonce, cifrado) y los tests anteriores
    # solo atacaban el "cifrado". Si alguien con acceso al disco del medico cambia
    # la sal del JSON, la misma password deriva otra KEK y el tag de GCM ya no
    # cuadra: ni con la password buena se puede abrir. Eso es lo correcto: mejor
    # no abrir que abrir con cosas tocadas
    def test_sal_del_fichero_cambiada(self):
        save_keystore(self.path, self.private_key, self.password, **PARAMS_TEST)

        # Control: tal como se guardo, si que se abre con la password buena
        clave = load_keystore(self.path, self.password, **PARAMS_TEST)
        self.assertEqual(
            clave.private_numbers(), self.private_key.private_numbers()
        )

        # Cambio la sal por otra de 16 bytes, tambien en base64, para que
        # el fichero siga pareciendo legitimo por dentro
        with open(self.path, "r") as f:
            datos = json.load(f)

        otra_sal = base64.b64encode(os.urandom(16)).decode("ascii")
        datos["sal"] = otra_sal

        with open(self.path, "w") as f:
            json.dump(datos, f)

        # La password buena ya no sirve: con la sal cambiada la KEK derivada
        # no es la que cifro la clave, asi que InvalidTag
        with self.assertRaises(InvalidTag):
            load_keystore(self.path, self.password, **PARAMS_TEST)


class TestProtect(unittest.TestCase):
    def setUp(self):
        self.private_key, _ = generate_private_public_key()
        self.kek = symmetric.generate_key()

    # Caso valido (protejo y desprotejo con la misma KEK, la clave es la misma)
    def test_ida_y_vuelta(self):
        blob = protect_private_key(self.private_key, self.kek)
        clave_recuperada = unprotect_private_key(blob, self.kek)
        self.assertEqual(
            clave_recuperada.private_numbers(), self.private_key.private_numbers()
        )

    # Caso invalido (KEK incorrecta)
    def test_kek_incorrecta(self):
        blob = protect_private_key(self.private_key, self.kek)
        otra_kek = symmetric.generate_key()
        with self.assertRaises(InvalidTag):
            unprotect_private_key(blob, otra_kek)


if __name__ == "__main__":
    unittest.main()
