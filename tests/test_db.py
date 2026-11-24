import os
import sqlite3
import unittest

from server import db

# Lo pruebo asi python -m unittest tests.test_db -v


def base_de_datos() -> sqlite3.Connection:
    """Base de datos limpia en memoria, con el esquema ya montado."""
    conn = db.connect(":memory:")
    db.create_schema(conn)
    return conn


class TestUsuarios(unittest.TestCase):
    def setUp(self):
        # Cada test arranca con una base de datos limpia en memoria
        self.conn = base_de_datos()

    # Alta y lectura: los bytes (sal y hash) entran y salen intactos
    def test_alta_y_lectura(self):
        salt = os.urandom(16)
        hash_password = os.urandom(32)

        user_id = db.create_user(self.conn, "ana", "paciente", salt, hash_password)
        self.assertIsInstance(user_id, int)

        usuario = db.get_user(self.conn, "ana")
        self.assertEqual(usuario["username"], "ana")
        self.assertEqual(usuario["rol"], "paciente")
        self.assertEqual(usuario["salt"], salt)
        self.assertEqual(usuario["hash_password"], hash_password)
        # Sin intentos fallidos y sin bloqueo al nacer la cuenta
        self.assertEqual(usuario["intentos"], 0)
        self.assertIsNone(usuario["bloqueado_hasta"])

    # Un usuario que no existe devuelve None, y el login podra dar siempre
    # el mismo mensaje de error sin revelar si existe o no
    def test_usuario_inexistente(self):
        self.assertIsNone(db.get_user(self.conn, "nadie"))

    # El estado del login se actualiza: intentos fallidos y bloqueo
    def test_update_login_state(self):
        user_id = db.create_user(self.conn, "ana", "paciente", b"s" * 16, b"h" * 32)

        db.update_login_state(self.conn, user_id, 3, 1737696000.0)
        usuario = db.get_user(self.conn, "ana")
        self.assertEqual(usuario["intentos"], 3)
        self.assertEqual(usuario["bloqueado_hasta"], 1737696000.0)

    # Username duplicado: la base de datos lo rechaza sola
    def test_username_duplicado(self):
        db.create_user(self.conn, "ana", "paciente", b"s" * 16, b"h" * 32)
        with self.assertRaises(sqlite3.IntegrityError):
            db.create_user(self.conn, "ana", "medico", b"s" * 16, b"h" * 32)


class TestCertificados(unittest.TestCase):
    def setUp(self):
        self.conn = base_de_datos()
        self.medico_id = db.create_user(
            self.conn, "garcia", "medico", b"s" * 16, b"h" * 32
        )

    # El certificado queda enlazado a la cuenta del medico
    def test_alta_y_lectura(self):
        db.add_certificate(self.conn, self.medico_id, "28/12345", "AA:BB", "cert pem")

        certificado = db.get_certificate(self.conn, self.medico_id)
        self.assertEqual(certificado["medico_id"], self.medico_id)
        self.assertEqual(certificado["colegiado"], "28/12345")
        self.assertEqual(certificado["serie"], "AA:BB")
        self.assertEqual(certificado["cert_pem"], "cert pem")

    def test_inexistente(self):
        self.assertIsNone(db.get_certificate(self.conn, 999))

    # admin.py se apoya en estos dos checks para rechazar altas repetidas
    def test_colegiado_y_serie_existentes(self):
        db.add_certificate(self.conn, self.medico_id, "28/12345", "AA:BB", "cert")
        self.assertTrue(db.colegiado_exists(self.conn, "28/12345"))
        self.assertTrue(db.serie_exists(self.conn, "AA:BB"))
        self.assertFalse(db.colegiado_exists(self.conn, "28/99999"))
        self.assertFalse(db.serie_exists(self.conn, "ZZ:ZZ"))

    # Colegiado y serie no se pueden repetir: dos medicos no pueden
    # presentarse con el mismo titulo, ni reciclar un certificado ya usado
    def test_duplicados(self):
        db.add_certificate(self.conn, self.medico_id, "28/12345", "AA:BB", "cert")

        otro_medico = db.create_user(self.conn, "sanz", "medico", b"s" * 16, b"h" * 32)
        with self.assertRaises(sqlite3.IntegrityError):
            db.add_certificate(self.conn, otro_medico, "28/12345", "CC:DD", "cert 2")
        with self.assertRaises(sqlite3.IntegrityError):
            db.add_certificate(self.conn, otro_medico, "28/67890", "AA:BB", "cert 3")


class TestRecetas(unittest.TestCase):
    def setUp(self):
        self.conn = base_de_datos()
        self.paciente_id = db.create_user(
            self.conn, "luis", "paciente", b"s" * 16, b"h" * 32
        )
        self.medico_id = db.create_user(self.conn, "garcia", "medico", b"s" * 16, b"h" * 32)

    def _enc(self):
        # Lo que sale de symmetric.encrypt: tres piezas separadas
        return {
            "nonce": os.urandom(12),
            "ciphertext": os.urandom(40),
            "tag": os.urandom(16),
        }

    # Se guarda el tag pegado al ciphertext (§5) y al leer sale separado
    # otra vez, tal como lo pide symmetric.decrypt
    def test_alta_y_lectura_con_el_tag_separado(self):
        enc = self._enc()
        db.add_receta(self.conn, "uuid-1", self.paciente_id, self.medico_id, enc, "2026-11-23")

        # En la columna cifrado van los dos pegados
        fila = self.conn.execute(
            "SELECT cifrado FROM recetas WHERE id = 'uuid-1'"
        ).fetchone()
        self.assertEqual(fila["cifrado"], enc["ciphertext"] + enc["tag"])

        # Y get_recetas_by_paciente las separa otra vez
        recetas = db.get_recetas_by_paciente(self.conn, self.paciente_id)
        self.assertEqual(len(recetas), 1)
        self.assertEqual(recetas[0]["nonce"], enc["nonce"])
        self.assertEqual(recetas[0]["ciphertext"], enc["ciphertext"])
        self.assertEqual(recetas[0]["tag"], enc["tag"])
        self.assertEqual(recetas[0]["id"], "uuid-1")

    # Cada paciente solo ve sus recetas (el derecho de base del historial)
    def test_solo_las_del_paciente(self):
        otro_paciente = db.create_user(self.conn, "marta", "paciente", b"s" * 16, b"h" * 32)

        db.add_receta(self.conn, "uuid-1", self.paciente_id, self.medico_id, self._enc(), "2026-11-23")
        db.add_receta(self.conn, "uuid-2", self.paciente_id, self.medico_id, self._enc(), "2026-11-24")
        db.add_receta(self.conn, "uuid-3", otro_paciente, self.medico_id, self._enc(), "2026-11-24")

        self.assertEqual(len(db.get_recetas_by_paciente(self.conn, self.paciente_id)), 2)
        self.assertEqual(len(db.get_recetas_by_paciente(self.conn, otro_paciente)), 1)

    # El ID repetido se rechaza: reenviar la misma receta (negativa 2.5) no duplica
    def test_id_repetido(self):
        enc = self._enc()
        db.add_receta(self.conn, "uuid-1", self.paciente_id, self.medico_id, enc, "2026-11-23")
        self.assertTrue(db.receta_exists(self.conn, "uuid-1"))
        with self.assertRaises(sqlite3.IntegrityError):
            db.add_receta(self.conn, "uuid-1", self.paciente_id, self.medico_id, enc, "2026-11-23")
        self.assertFalse(db.receta_exists(self.conn, "uuid-otro"))


class TestLogYClaves(unittest.TestCase):
    def setUp(self):
        self.conn = base_de_datos()

    # Las entradas del log salen en orden y con los bytes del hmac intactos:
    # verify_chain depende de las dos cosas
    def test_log_en_orden(self):
        db.add_log_entry(self.conn, "2026-11-23T10:00", "ana", "alta_farmaceutico", b"\x01" * 32)
        db.add_log_entry(self.conn, "2026-11-23T10:05", "ana", "alta_medico", b"\x02" * 32)

        entradas = db.get_log(self.conn)
        self.assertEqual(len(entradas), 2)
        self.assertEqual(entradas[0]["usuario"], "ana")
        self.assertEqual(entradas[0]["evento"], "alta_farmaceutico")
        self.assertEqual(entradas[0]["hmac"], b"\x01" * 32)
        self.assertEqual(entradas[1]["hmac"], b"\x02" * 32)

    # Las tres filas de claves_servidor (§5): maestra, dek y firma_servidor
    def test_claves_del_servidor(self):
        db.save_server_key(self.conn, "maestra", b"sal", b"", b"")
        db.save_server_key(self.conn, "dek", b"", b"nonce", b"cifrado-dek")
        db.save_server_key(self.conn, "firma_servidor", b"", b"nonce-2", b"cifrado-firma")

        dek = db.get_server_key(self.conn, "dek")
        self.assertEqual(dek["nonce"], b"nonce")
        self.assertEqual(dek["cifrado"], b"cifrado-dek")

        maestra = db.get_server_key(self.conn, "maestra")
        self.assertEqual(maestra["sal"], b"sal")

        self.assertIsNone(db.get_server_key(self.conn, "no_existe"))


class TestInyeccionSQL(unittest.TestCase):
    """Prueba negativa del plan: la SQL va SIEMPRE parametrizada."""

    def setUp(self):
        self.conn = base_de_datos()
        db.create_user(self.conn, "ana", "paciente", b"s" * 16, b"h" * 32)

    # El intento clasico: si la SQL se montara concatenando texto, el
    # nombre "' OR 1=1 --" cerraria la comilla, acertaria con 1=1 y
    # devolveria TODOS los usuarios. Parametrizada es solo un nombre
    # ridificado que no existe: devuelve None
    def test_or_1_1_no_devuelve_nada(self):
        self.assertIsNone(db.get_user(self.conn, "' OR 1=1 --"))
        self.assertIsNone(db.get_user(self.conn, "ana' OR '1'='1"))

        # Y la tabla sigue teniendo exactamente un usuario, no todos
        total = self.conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]
        self.assertEqual(total, 1)

    # Un nombre con comillas se puede registrar de forma legitima: se guarda
    # como texto literal y la consulta solo encuentra esa fila exacta
    def test_usuario_con_comillas(self):
        nombre = "o'brien"
        db.create_user(self.conn, nombre, "paciente", b"s" * 16, b"h" * 32)

        usuario = db.get_user(self.conn, nombre)
        self.assertEqual(usuario["username"], nombre)
        self.assertIsNone(db.get_user(self.conn, "o'brien' OR '1'='1"))


if __name__ == "__main__":
    unittest.main()
