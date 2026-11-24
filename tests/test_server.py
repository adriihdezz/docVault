import os
import tempfile
import unittest

from crypto_core import asymmetric, certificates, key_manager
from crypto_core.asymmetric import generate_private_public_key
from server import db, server

# Parametros bajos SOLO para los tests de Argon2id, para que no tarden
# La CLI (lo que se ejecuta de verdad) usa siempre los por defecto
PARAMS_TEST = {"iterations": 1, "memory_cost": 1024, "lanes": 1}

# Lo pruebo asi python -m unittest tests.test_server -v


class TestInitServer(unittest.TestCase):
    def setUp(self):
        # Carpeta temporal que hace de server/data/, se borra sola al acabar
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.db_path = os.path.join(carpeta.name, "docvault.db")
        self.export_path = os.path.join(carpeta.name, "server_public.pem")
        self.contrasena = "contrasena maestra del servidor"

    # --- Positivos ---

    # init deja las tres filas de claves_servidor y exporta la clave publica
    def test_init_crea_las_filas_y_exporta(self):
        ok = server.init_server(
            self.db_path, self.export_path, self.contrasena, **PARAMS_TEST
        )
        self.assertTrue(ok)

        conn = db.connect(self.db_path)
        for nombre in ("maestra", "dek", "firma_servidor"):
            self.assertIsNotNone(db.get_server_key(conn, nombre), nombre)

        # La fila maestra guarda la sal (no es secreta, sin ella no hay forma
        # ni de intentarlo); y ni la dek ni la firma guardan ninguna
        maestra = db.get_server_key(conn, "maestra")
        self.assertEqual(len(maestra["sal"]), 16)

        # El PEM exportado carga como clave publica ECDSA
        with open(self.export_path, "rb") as f:
            publica = asymmetric.public_key_from_pem(f.read())
        self.assertIsNotNone(publica)
        conn.close()

    # --- Negativos ---

    # Un servidor ya instalado no se pisa: regenerar invalidaria recetas y
    # certificados ya emitidos
    def test_init_no_pisa(self):
        ok = server.init_server(
            self.db_path, self.export_path, self.contrasena, **PARAMS_TEST
        )
        self.assertTrue(ok)

        # El DEK envuelta de ahora tiene que seguir siendo el mismo despues
        # del intento fallido de re-init
        conn = db.connect(self.db_path)
        dek_antes = db.get_server_key(conn, "dek")["cifrado"]
        conn.close()

        self.assertFalse(
            server.init_server(
                self.db_path, self.export_path, "otra contrasena", **PARAMS_TEST
            )
        )

        conn = db.connect(self.db_path)
        self.assertEqual(db.get_server_key(conn, "dek")["cifrado"], dek_antes)
        conn.close()


class TestServerLoad(unittest.TestCase):
    def setUp(self):
        # Carpeta temporal que hace de server/ entera (data y trust)
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.db_path = os.path.join(carpeta.name, "docvault.db")
        self.export_path = os.path.join(carpeta.name, "server_public.pem")
        self.contrasena = "contrasena maestra del servidor"

        # Cada test instala su servidor antes de cargarlo
        self.assertTrue(
            server.init_server(
                self.db_path, self.export_path, self.contrasena, **PARAMS_TEST
            )
        )

        # Y su CA de confianza en server/trust/, como manda §6
        ca_key, _ = generate_private_public_key()
        self.ca_cert = certificates.create_ca_certificate(ca_key)
        self.ca_cert_path = os.path.join(carpeta.name, "ca_cert.pem")
        with open(self.ca_cert_path, "wb") as f:
            f.write(certificates.to_pem(self.ca_cert))

    def _cargar(self, contrasena=None):
        servidor = server.Server.load(
            self.db_path,
            password=contrasena or self.contrasena,
            ca_cert_path=self.ca_cert_path,
            **PARAMS_TEST,
        )
        # El conn se cierra antes de que la carpeta temporal se borre
        self.addCleanup(servidor.conn.close)
        return servidor

    # --- Positivos ---

    # load reconstruye en memoria la misma DEK que se creó en el init:
    # derivaciones + unwrap tienen que dar exactamente los mismos bytes
    def test_load_reconstruye_la_dek(self):
        servidor = self._cargar()

        # La DEK recalculada a mano desde la base de datos
        conn = db.connect(self.db_path)
        maestra = db.get_server_key(conn, "maestra")
        fila_dek = db.get_server_key(conn, "dek")
        claves = key_manager.derive_server_keys(
            key_manager.derive_master_secret(
                self.contrasena, maestra["sal"], **PARAMS_TEST
            )
        )
        dek_manual = key_manager.unwrap_dek(fila_dek, claves["storage_kek"])

        self.assertEqual(servidor.dek, dek_manual)
        self.assertEqual(len(servidor.dek), 32)
        conn.close()

    # La clave de firma que carga es la que corresponde a la publica exportada
    def test_load_clave_de_firma_buena(self):
        servidor = self._cargar()

        with open(self.export_path, "rb") as f:
            publica = asymmetric.public_key_from_pem(f.read())

        # Lo firmado con la privada cargada verifica con la publica exportada
        firma = asymmetric.sign(servidor.signing_key, b"DocVault-v1|hola")
        self.assertTrue(asymmetric.check_sign(publica, b"DocVault-v1|hola", firma))

    # Y se llevan tambien la clave del log y el certificado de la CA
    def test_load_estado_completo(self):
        servidor = self._cargar()

        self.assertEqual(len(servidor.log_key), 32)
        self.assertEqual(servidor.ca_cert, self.ca_cert)

    # --- Negativos ---

    # La contraseña maestra incorrecta: la KEK derivada es otra y el tag de
    # la DEK no cuadra (InvalidTag). Mensaje claro y no se arranca
    def test_load_contrasena_mala_no_arranca(self):
        with self.assertRaises(SystemExit):
            self._cargar(contrasena="contrasena equivocada")

    # Cargar sobre una base de datos sin inicializar tampoco arranca
    def test_load_sin_inicializar(self):
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        db_vacia = os.path.join(carpeta.name, "vacia.db")

        with self.assertRaises(SystemExit):
            server.Server.load(
                db_vacia,
                password="la que sea",
                ca_cert_path=self.ca_cert_path,
                **PARAMS_TEST,
            )

    # Un atacante cambia un bit de la DEK envuelta en disco: con la contraseña buena, el tag no cuadra
    def test_load_dek_manipulada_no_arranca(self):
        # Hago de atacante: abro la BD y leo la DEK envuelta
        conn = db.connect(self.db_path)
        fila = db.get_server_key(conn, "dek")
        assert fila is not None, "init deberia haber dejado la fila dek"

        # Cambio un solo bit del cifrado
        cifrado = bytearray(fila["cifrado"])
        cifrado[0] ^= 1

        # Lo guardo a mano: db.py no tiene funcion para modificar claves, el servidor nunca lo hace
        conn.execute(
            "UPDATE claves_servidor SET cifrado = ? WHERE nombre = 'dek'", (bytes(cifrado),)
        )
        conn.close()

        # Con la contraseña buena tampoco arranca: AES-GCM no devuelve una DEK "casi buena"
        with self.assertRaises(SystemExit):
            self._cargar()


if __name__ == "__main__":
    unittest.main()
