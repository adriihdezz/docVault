import os
import tempfile
import time
import unittest
from unittest import mock

from client.connection import Connection
from common import protocol
from crypto_core import asymmetric, certificates
from crypto_core.channel import HandshakeError, ReplayError
from server import db, server

# Parametros bajos de Argon2id SOLO para los tests: la CLI usa los por defecto
PARAMS_TEST = {"iterations": 1, "memory_cost": 1024, "lanes": 1}

USUARIO = "ana"
CONTRASENA = "Contrasena123"

# Lo pruebo asi python -m unittest tests.test_integration -v


# Preparacion comun: servidor nuevo y Connection en cada test, para que no se ensucien
class ServidorDePrueba(unittest.TestCase):
    def setUp(self):
        # Carpeta temporal que hace de server/data/ y de trust/, se borra sola
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        db_path = os.path.join(carpeta.name, "docvault.db")
        export_path = os.path.join(carpeta.name, "server_public.pem")
        contrasena_maestra = "contrasena maestra del servidor"

        # Los tests de _log cargan un segundo Server sobre la misma BD
        self.db_path = db_path
        self.ca_cert_path = ca_cert_path = os.path.join(carpeta.name, "ca_cert.pem")
        self.contrasena_maestra = contrasena_maestra

        # Instalo el servidor, como python -m server.server init
        self.assertTrue(
            server.init_server(db_path, export_path, contrasena_maestra, **PARAMS_TEST)
        )

        # CA de prueba en trust/, porque load la pide
        ca_key, _ = asymmetric.generate_private_public_key()
        with open(ca_cert_path, "wb") as f:
            f.write(certificates.to_pem(certificates.create_ca_certificate(ca_key)))

        # Cargo el servidor, como hara cada CLI al arrancar
        self.servidor = server.Server.load(
            db_path,
            password=contrasena_maestra,
            ca_cert_path=ca_cert_path,
            **PARAMS_TEST,
        )
        # El conn se cierra antes de que la carpeta temporal se borre
        self.addCleanup(self.servidor.conn.close)

        # Leo la publica del servidor del PEM exportado, como la CLI de trust/
        with open(export_path, "rb") as f:
            self.publica_servidor = asymmetric.public_key_from_pem(f.read())

        # Me conecto: aqui ya se hace el handshake
        self.conexion = Connection(self.servidor, self.publica_servidor)


class TestCanal(ServidorDePrueba):
    # --- Positivos ---

    # El handshake deja el mismo canal en los dos lados: la peticion va y la respuesta vuelve
    def test_ida_y_vuelta(self):
        respuesta = self.conexion.enviar(
            self.servidor.registro, username=USUARIO, password=CONTRASENA
        )

        self.assertEqual(respuesta, {"ok": True, "datos": None, "error": None})
        self.assertIsNotNone(db.get_user(self.servidor.conn, USUARIO))

    # --- Negativos ---

    # Un impostor firma con otra privada: con la publica de trust/ no cuadra (MITM)
    def test_servidor_falso(self):
        _, otra_publica = asymmetric.generate_private_public_key()

        with self.assertRaises(HandshakeError):
            Connection(self.servidor, otra_publica)

    # Un atacante reenvia los mismos bytes cifrados: su contador ya se uso y se rechaza
    def test_replay(self):
        peticion = protocol.encode({"username": USUARIO, "password": CONTRASENA})
        cifrado = self.conexion.canal.encrypt_message(peticion)

        # La primera vez entra bien
        self.servidor.registro(cifrado)

        # La copia exacta, no
        with self.assertRaises(ReplayError):
            self.servidor.registro(cifrado)

    # Ana entra y llega un handshake nuevo sin login: no hereda el rol de Ana
    def test_sesion_vacia_tras_handshake(self):
        self.conexion.enviar(
            self.servidor.registro, username=USUARIO, password=CONTRASENA
        )
        self.conexion.enviar(self.servidor.login, username=USUARIO, password=CONTRASENA)
        self.assertTrue(self.servidor._requiere_rol("paciente"))

        # Conexion nueva, sin login
        Connection(self.servidor, self.publica_servidor)

        self.assertIsNone(self.servidor.sesion)
        self.assertFalse(self.servidor._requiere_rol("paciente"))



class TestLogin(ServidorDePrueba):
    def setUp(self):
        super().setUp()
        # Casi todos los tests necesitan que ana ya exista
        respuesta = self.conexion.enviar(
            self.servidor.registro, username=USUARIO, password=CONTRASENA
        )
        self.assertTrue(respuesta["ok"])

    def _login(self, password, username=USUARIO):
        return self.conexion.enviar(
            self.servidor.login, username=username, password=password
        )

    def _fallar(self, veces):
        for _ in range(veces):
            self._login("Equivocada123")

    # get_user y la sesion pueden ser None: si lo son, falla aqui con un mensaje claro
    def _usuario(self, username=USUARIO) -> dict:
        usuario = db.get_user(self.servidor.conn, username)
        assert usuario is not None, "el usuario deberia existir"
        return usuario

    def _sesion(self) -> dict:
        sesion = self.servidor.sesion
        assert sesion is not None, "deberia haber sesion"
        return sesion

    # --- Positivos ---

    # Con la contraseña buena entra, devuelve su rol y la sesion queda rellena
    def test_login_correcto(self):
        respuesta = self._login(CONTRASENA)

        self.assertTrue(respuesta["ok"])
        self.assertEqual(respuesta["datos"], {"rol": "paciente"})
        self.assertEqual(self._sesion()["usuario"], USUARIO)
        self.assertEqual(self._sesion()["rol"], "paciente")

    # --- Negativos ---

    # Con la mala no entra, error generico, sin sesion y el fallo se cuenta
    def test_contrasena_incorrecta(self):
        respuesta = self._login("Equivocada123")

        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], server.ERROR_LOGIN)
        self.assertIsNone(self.servidor.sesion)
        self.assertEqual(self._usuario()["intentos"], 1)

    # Enumeracion de usuarios: el texto tiene que ser EXACTAMENTE el de la contraseña mala
    def test_usuario_inexistente_mismo_mensaje(self):
        mala = self._login("Equivocada123")
        inexistente = self._login(CONTRASENA, username="nadie")

        self.assertFalse(inexistente["ok"])
        self.assertEqual(inexistente["error"], mala["error"])

    # Tras 5 fallos pruebo la buena: si no entra, solo puede ser por el bloqueo
    def test_bloqueo_al_quinto_fallo(self):
        self._fallar(server.MAX_INTENTOS)

        usuario = self._usuario()
        self.assertEqual(usuario["intentos"], server.MAX_INTENTOS)
        self.assertIsNotNone(usuario["bloqueado_hasta"])

        respuesta = self._login(CONTRASENA)
        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], server.ERROR_LOGIN)
        self.assertIsNone(self.servidor.sesion)

    # El bloqueo no es permanente: en vez de esperar 5 minutos, engaño al servidor con la hora
    def test_desbloqueo_pasados_5_minutos(self):
        self._fallar(server.MAX_INTENTOS)
        ahora = time.time()

        # Un segundo antes de que acabe: sigue bloqueado
        casi = ahora + server.SEGUNDOS_BLOQUEO - 1
        with mock.patch.object(server.time, "time", return_value=casi):
            self.assertFalse(self._login(CONTRASENA)["ok"])

        # Pasados los 5 minutos: entra y los intentos vuelven a cero
        despues = ahora + server.SEGUNDOS_BLOQUEO + 1
        with mock.patch.object(server.time, "time", return_value=despues):
            self.assertTrue(self._login(CONTRASENA)["ok"])

        usuario = self._usuario()
        self.assertEqual(usuario["intentos"], 0)
        self.assertIsNone(usuario["bloqueado_hasta"])

    # El servidor comprueba la politica aunque la CLI se la salte: no se crea
    def test_registro_contrasena_debil(self):
        respuesta = self.conexion.enviar(
            self.servidor.registro, username="luis", password="corta"
        )

        self.assertFalse(respuesta["ok"])
        self.assertIn("contraseña no valida", respuesta["error"])
        self.assertIsNone(db.get_user(self.servidor.conn, "luis"))


class TestLog(ServidorDePrueba):
    """Server._log: el log encadenado dentro de una transaccion (§4.4)."""

    # Varias entradas seguidas dejan la cadena cuadrando
    def test_log_encadena(self):
        self.servidor._log(USUARIO, "alta_farmaceutico")
        self.servidor._log(USUARIO, "alta_medico")
        self.servidor._log("luis", "login")

        self.assertIsNone(self.servidor.verificar_log())
        self.assertEqual(len(db.get_log(self.servidor.conn)), 3)

    # El caso de las varias CLIs abiertas: dos Server, cada uno con su
    # proceso, escribiendo entradas alternadas sobre la MISMA base de datos.
    # La transaccion hace que encadenen una detras de otra; sin BEGIN
    # IMMEDIATE las dos leian el mismo "ultimo hmac" y la cadena se romperia
    # sola, sin ningun ataque
    def test_dos_servers_alternando(self):
        otro = server.Server.load(
            self.db_path,
            password=self.contrasena_maestra,
            ca_cert_path=self.ca_cert_path,
            **PARAMS_TEST,
        )
        self.addCleanup(otro.conn.close)

        for i in range(3):
            self.servidor._log("server-1", "evento-" + str(i))
            otro._log("server-2", "evento-" + str(i))

        # La cadena cuadra vista desde los dos procesos
        self.assertIsNone(self.servidor.verificar_log())
        self.assertIsNone(otro.verificar_log())

        # Y las entradas han quedado alternadas: ninguna ha pisado a otra
        filas = db.get_log(self.servidor.conn)
        self.assertEqual([fila["usuario"] for fila in filas], ["server-1", "server-2"] * 3)

    # Si alguien cambia una entrada del log directamente en la base de datos,
    # la cadena lo delata: verificar_log dice por donde se rompio
    def test_log_manipulado(self):
        self.servidor._log(USUARIO, "alta_medico")
        self.servidor._log(USUARIO, "login")

        # Cambio el evento de la primera entrada a pelo en la BD
        self.servidor.conn.execute(
            "UPDATE log SET evento = 'borrado_receta' WHERE id = 1"
        )

        self.assertEqual(self.servidor.verificar_log(), 0)


if __name__ == "__main__":
    unittest.main()
