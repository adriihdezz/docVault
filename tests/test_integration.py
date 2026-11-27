import base64
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes

from client import pharmacist
from client.connection import Connection
from common import protocol, receta
from crypto_core import asymmetric, certificates
from crypto_core.channel import HandshakeError, ReplayError
from server import admin, db, server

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

        # CA de prueba en trust/, porque load la pide. La clave y el
        # certificado se guardan en self: los tests de admin emiten con ella
        # certificados de medico, como haria la CA de verdad
        self.ca_key, _ = asymmetric.generate_private_public_key()
        self.ca_cert = certificates.create_ca_certificate(self.ca_key)
        with open(ca_cert_path, "wb") as f:
            f.write(certificates.to_pem(self.ca_cert))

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

    # Emite un certificado de medico firmado por la CA de pruebas, lo que
    # haria la CA de verdad cuando el medico presenta su CSR. Devuelve
    # tambien la clave privada del medico: TestRecetas firma con ella
    def cert_medico(self, colegiado: str, ca_key=None, dias: int = 730):
        if ca_key is None:
            ca_key = self.ca_key
        key, _ = asymmetric.generate_private_public_key()
        csr = certificates.create_csr(key, "Dra. Luisa", colegiado)
        cert = certificates.issue_certificate(csr, self.ca_cert, ca_key, dias=dias)
        return key, certificates.to_pem(cert)

    # Un certificado de nuestra CA pero con el periodo de validez ya
    # cerrado: un titulo verdadero que fenecio ayer. issue_certificate no
    # vale para esto (la libreria exige que venza despues de nacer), asi
    # que se monta a mano con las fechas en el pasado
    def cert_caducado(self, colegiado: str) -> bytes:
        key, _ = asymmetric.generate_private_public_key()
        csr = certificates.create_csr(key, "Dra. Luisa", colegiado)
        ahora = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(self.ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora - timedelta(days=730))
            .not_valid_after(ahora - timedelta(days=1))
            .sign(self.ca_key, hashes.SHA256())
        )
        return certificates.to_pem(cert)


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


class TestAdmin(ServidorDePrueba):
    """admin.py: las altas de farmaceuticos y medicos (§2.3)."""

    # --- Farmaceutico ---

    def test_alta_farmaceutico(self):
        self.assertTrue(
            admin.alta_farmaceutico(self.servidor, "luis", CONTRASENA)
        )

        # Queda guardado con el rol que toca y apuntado en el log
        usuario = db.get_user(self.servidor.conn, "luis")
        self.assertEqual(usuario["rol"], "farmaceutico")
        self.assertIsNone(self.servidor.verificar_log())

    def test_farmaceutico_duplicado(self):
        admin.alta_farmaceutico(self.servidor, "luis", CONTRASENA)
        self.assertFalse(
            admin.alta_farmaceutico(self.servidor, "luis", CONTRASENA)
        )

    def test_farmaceutico_contrasena_debil(self):
        self.assertFalse(
            admin.alta_farmaceutico(self.servidor, "luis", "corta")
        )
        self.assertIsNone(db.get_user(self.servidor.conn, "luis"))

    # --- Medico ---

    def test_alta_medico(self):
        _, cert_pem = self.cert_medico("28001")
        self.assertTrue(
            admin.alta_medico(
                self.servidor, "luisa", CONTRASENA, cert_pem, self.ca_cert_path
            )
        )

        # La cuenta existe con rol medico y su certificado esta enlazado
        usuario = db.get_user(self.servidor.conn, "luisa")
        self.assertEqual(usuario["rol"], "medico")
        cert = db.get_certificate(self.servidor.conn, usuario["id"])
        self.assertEqual(cert["colegiado"], "28001")
        self.assertIsNone(self.servidor.verificar_log())

    # PRUEBA NEGATIVA 1: un certificado firmado por una CA distinta. Es el
    # "titulo falso de otra notaria": bonito, pero nuestra notaria no lo firmo
    def test_cert_otra_ca(self):
        otra_key, _ = asymmetric.generate_private_public_key()
        _, cert_pem = self.cert_medico("28001", ca_key=otra_key)

        self.assertFalse(
            admin.alta_medico(
                self.servidor, "luisa", CONTRASENA, cert_pem, self.ca_cert_path
            )
        )
        # Y no ha quedado ni cuenta ni certificado a medias
        self.assertIsNone(db.get_user(self.servidor.conn, "luisa"))

    # PRUEBA NEGATIVA 2: certificado de verdad de nuestra CA, pero caducado
    def test_cert_caducado(self):
        cert_pem = self.cert_caducado("28001")

        self.assertFalse(
            admin.alta_medico(
                self.servidor, "luisa", CONTRASENA, cert_pem, self.ca_cert_path
            )
        )
        self.assertIsNone(db.get_user(self.servidor.conn, "luisa"))

    # PRUEBA NEGATIVA 3: dos cuentas con el mismo colegiado
    def test_colegiado_repetido(self):
        _, cert_pem = self.cert_medico("28001")
        self.assertTrue(
            admin.alta_medico(
                self.servidor, "luisa", CONTRASENA, cert_pem, self.ca_cert_path
            )
        )

        # Otro medico (otra clave, otro certificado) con EL MISMO colegiado
        _, cert_otro = self.cert_medico("28001")
        self.assertFalse(
            admin.alta_medico(
                self.servidor, "marta", CONTRASENA, cert_otro, self.ca_cert_path
            )
        )
        # Mara no existe
        self.assertIsNone(db.get_user(self.servidor.conn, "marta"))

    # PRUEBA NEGATIVA 4: el mismo certificado intentando crear otra cuenta.
    # Un titulo no puede presentar dos medicos distintos
    def test_cert_repetido(self):
        _, cert_pem = self.cert_medico("28001")
        self.assertTrue(
            admin.alta_medico(
                self.servidor, "luisa", CONTRASENA, cert_pem, self.ca_cert_path
            )
        )

        self.assertFalse(
            admin.alta_medico(
                self.servidor, "marta", CONTRASENA, cert_pem, self.ca_cert_path
            )
        )
        self.assertIsNone(db.get_user(self.servidor.conn, "marta"))


# historial y las recetas cifradas (§2.6, §4.2)
class TestHistorial(ServidorDePrueba):
    def setUp(self):
        super().setUp()

        # Registro a ana y a luis, los dos pacientes
        for username in (USUARIO, "luis"):
            respuesta = self.conexion.enviar(
                self.servidor.registro, username=username, password=CONTRASENA
            )
            self.assertTrue(respuesta["ok"])

        # Guardo una receta de ana directamente: aquí no se verifica la firma
        self.receta = receta.new_receta(
            USUARIO,
            "luisa",
            123456789,
            "ibuprofeno",
            "600 mg",
            "cada 8 horas",
            "2030-01-01T00:00:00+00:00",
        )
        self.firma = b"firma de prueba"
        ana = db.get_user(self.servidor.conn, USUARIO)
        self.servidor._guardar_cifrada(self.receta, self.firma, ana["id"], 2)

    def _login(self, username):
        respuesta = self.conexion.enviar(
            self.servidor.login, username=username, password=CONTRASENA
        )
        self.assertTrue(respuesta["ok"])

    def _historial(self, **datos):
        respuesta = self.conexion.enviar(self.servidor.historial, **datos)
        self.assertTrue(respuesta["ok"])
        return respuesta["datos"]["recetas"]

    # --- Positivos ---

    # Ana pide su historial y la receta sale igual que entró
    def test_receta_guardada_y_recuperada(self):
        self._login(USUARIO)
        recetas = self._historial()

        self.assertEqual(len(recetas), 1)
        self.assertEqual(recetas[0]["receta"], self.receta)

        # Al paciente no le mando la firma
        self.assertNotIn("firma", recetas[0])

        # En la BD no queda nada en claro
        fila = self.servidor.conn.execute("SELECT cifrado FROM recetas").fetchone()
        self.assertNotIn(b"ibuprofeno", fila["cifrado"])

        # Y la consulta queda en el log, con la cadena cuadrando
        ultima = db.get_log(self.servidor.conn)[-1]
        self.assertEqual(ultima["usuario"], USUARIO)
        self.assertEqual(ultima["evento"], "historial de " + USUARIO)
        self.assertIsNone(self.servidor.verificar_log())

    # --- Negativos ---

    # PRUEBA NEGATIVA 3: cambio el último byte del cifrado (el tag) en la BD
    def test_tag_cambiado(self):
        fila = self.servidor.conn.execute("SELECT id, cifrado FROM recetas").fetchone()
        cifrado = bytearray(fila["cifrado"])
        cifrado[-1] ^= 0x01
        self.servidor.conn.execute(
            "UPDATE recetas SET cifrado = ? WHERE id = ?", (bytes(cifrado), fila["id"])
        )

        self._login(USUARIO)
        recetas = self._historial()

        # Sale marcada como corrupta y sin nada de su contenido
        self.assertEqual(recetas, [{"id": self.receta["id"], "corrupta": True}])

    # Muevo el cifrado de ana a luis sin tocar un byte: la AAD no cuadra
    def test_cifrado_movido_a_otro_paciente(self):
        luis = db.get_user(self.servidor.conn, "luis")
        self.servidor.conn.execute("UPDATE recetas SET paciente_id = ?", (luis["id"],))

        self._login("luis")
        recetas = self._historial()

        # Luis no ve la receta de ana: le sale corrupta
        self.assertEqual(recetas, [{"id": self.receta["id"], "corrupta": True}])

    # PRUEBA NEGATIVA 4: luis pide el historial de ana y recibe el suyo
    def test_paciente_pide_historial_de_otro(self):
        self._login("luis")
        recetas = self._historial(paciente=USUARIO)

        # El suyo está vacío: lo que mandó se ignora
        self.assertEqual(recetas, [])

        # Y en el log consta que consultó el suyo, no el de ana
        ultima = db.get_log(self.servidor.conn)[-1]
        self.assertEqual(ultima["evento"], "historial de luis")

    # Sin login no hay historial de nadie
    def test_sin_sesion(self):
        respuesta = self.conexion.enviar(self.servidor.historial, paciente=USUARIO)

        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], "no tienes permiso")


class TestRecetas(ServidorDePrueba):
    """guardar_receta: las seis comprobaciones de §2.5, y veredicto (§2.7).

    OJO con las conexiones: el servidor tiene UN canal a la vez, asi que cada
    Connection nueva invalida a la anterior. En cada test se conecta primero
    el medico (guarda) y luego, si hace falta, el que consulta.
    """

    def setUp(self):
        super().setUp()

        # El paciente de la receta, por la via del registro normal
        self.conexion.enviar(
            self.servidor.registro, username=USUARIO, password=CONTRASENA
        )

        # La Dra. Luisa de alta como en admin.py, con su certificado
        self.clave_medico, cert_pem = self.cert_medico("28001")
        self.cert_pem = cert_pem.decode("utf-8")
        self.assertTrue(
            admin.alta_medico(
                self.servidor, "luisa", CONTRASENA, cert_pem, self.ca_cert_path
            )
        )

        # El medico se conecta y hace login: a partir de aqui self.conexion
        # (la de setUp) ya no vale, el canal del servidor es este
        self.medico = Connection(self.servidor, self.publica_servidor)
        respuesta = self.medico.enviar(
            self.servidor.login, username="luisa", password=CONTRASENA
        )
        self.assertTrue(respuesta["ok"])

        # La serie del certificado tal y como la guardo la BD (str)
        cert_db = db.get_certificate(
            self.servidor.conn, db.get_user(self.servidor.conn, "luisa")["id"]
        )
        self.serie = cert_db["serie"]

    # --- Helpers ---

    # Una receta buena, con los cambios que el test quiera
    def receta_nueva(self, **cambios):
        rec = receta.new_receta(
            USUARIO,
            "luisa",
            self.serie,
            "ibuprofeno",
            "600 mg",
            "cada 8 horas",
            (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
        )
        rec.update(cambios)
        return rec

    # Firma con la clave del medico y sale en base64, como viaja en el JSON
    def firmar(self, rec):
        firma = asymmetric.sign(self.clave_medico, receta.canonical_json(rec))
        return base64.b64encode(firma).decode("ascii")

    def guardar(self, rec, firma=None, cert=None):
        return self.medico.enviar(
            self.servidor.guardar_receta,
            receta=rec,
            firma=firma if firma is not None else self.firmar(rec),
            cert=cert if cert is not None else self.cert_pem,
        )

    # --- Juntos: una receta entra, se guarda cifrada y se recupera ---

    def test_receta_aceptada_y_en_historial(self):
        rec = self.receta_nueva()
        self.assertTrue(self.guardar(rec)["ok"])

        # El alta quedo apuntada en el log, con la cadena cuadrando
        ultima = db.get_log(self.servidor.conn)[-1]
        self.assertEqual(ultima["evento"], "receta " + rec["id"])
        self.assertIsNone(self.servidor.verificar_log())

        # Ana la ve en su historial (conexion y login nuevos: el suyo)
        ana = Connection(self.servidor, self.publica_servidor)
        ana.enviar(self.servidor.login, username=USUARIO, password=CONTRASENA)
        respuesta = ana.enviar(self.servidor.historial)
        recetas = respuesta["datos"]["recetas"]

        self.assertEqual(len(recetas), 1)
        self.assertEqual(recetas[0]["receta"], rec)

        # Y en la base de datos no queda nada en claro
        fila = self.servidor.conn.execute("SELECT cifrado FROM recetas").fetchone()
        self.assertNotIn(b"ibuprofeno", fila["cifrado"])

    # --- Las seis comprobaciones, una por una ---

    # PRUEBA NEGATIVA 2: la dosis cambia DESPUES de firmar. La firma era
    # buena, pero ya no cuadra con lo que viaja
    def test_dosis_cambiada_tras_firmar(self):
        rec = self.receta_nueva()
        firma = self.firmar(rec)

        # El atacante (el propio servidor o la BD, §7.2) retoca la dosis
        rec["dosis"] = "800 mg"

        respuesta = self.guardar(rec, firma=firma)
        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], "firma no valida")

    # Certificado valido de la CA... pero de otro medico: no es el de la cuenta
    def test_cert_de_otro_medico(self):
        rec = self.receta_nueva()
        _, cert_otro = self.cert_medico("28002")

        respuesta = self.guardar(rec, cert=cert_otro.decode("utf-8"))
        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], "el certificado no es el de tu cuenta")

    # La receta dice que la firmo otro medico distinto del de la sesion
    def test_medico_distinto_de_la_sesion(self):
        rec = self.receta_nueva(medico="marta")

        respuesta = self.guardar(rec)
        self.assertFalse(respuesta["ok"])
        self.assertEqual(
            respuesta["error"], "la receta lleva otro medico distinto de la sesion"
        )

    # Replay: reenviar la misma receta firmada no la duplica
    def test_id_repetido(self):
        rec = self.receta_nueva()
        firma = self.firmar(rec)

        self.assertTrue(self.guardar(rec, firma=firma)["ok"])

        # Y otra vez tal cual
        respuesta = self.guardar(rec, firma=firma)
        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], "ya existe una receta con ese id")

        # En la BD sigue habiendo una sola
        total = self.servidor.conn.execute("SELECT COUNT(*) FROM recetas").fetchone()
        self.assertEqual(total[0], 1)

    # Una receta firmada ayer (bien firmada, todo correcto) no vale hoy
    def test_emision_antigua(self):
        rec = self.receta_nueva()
        rec["fecha_emision"] = (
            datetime.now(timezone.utc) - timedelta(hours=1)
        ).isoformat()

        # La firma es correcta sobre esta receta: el rechazo es por la fecha
        respuesta = self.guardar(rec)
        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], "la fecha de emision no es actual")

    # Paciente que no existe: no se guarda una receta al vacio
    def test_paciente_inexistente(self):
        rec = self.receta_nueva(paciente="nadie")

        respuesta = self.guardar(rec)
        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], "el paciente de la receta no existe")

    # --- Roles (§1.3): quien no puede crear recetas ---

    # Un farmaceutico con su sesion buena intenta crear una receta
    def test_farmaceutico_no_crea_recetas(self):
        self.assertTrue(admin.alta_farmaceutico(self.servidor, "farma", CONTRASENA))

        farmacia = Connection(self.servidor, self.publica_servidor)
        farmacia.enviar(self.servidor.login, username="farma", password=CONTRASENA)

        rec = self.receta_nueva()
        firma = self.firmar(rec)
        respuesta = farmacia.enviar(
            self.servidor.guardar_receta, receta=rec, firma=firma, cert=self.cert_pem
        )

        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], "solo un medico puede crear recetas")

    # Ni un paciente
    def test_paciente_no_crea_recetas(self):
        ana = Connection(self.servidor, self.publica_servidor)
        ana.enviar(self.servidor.login, username=USUARIO, password=CONTRASENA)

        rec = self.receta_nueva()
        firma = self.firmar(rec)
        respuesta = ana.enviar(
            self.servidor.guardar_receta, receta=rec, firma=firma, cert=self.cert_pem
        )

        self.assertFalse(respuesta["ok"])

    # --- Veredicto del farmaceutico (§2.7) ---

    def test_veredicto_farmaceutico(self):
        rec = self.receta_nueva()
        self.assertTrue(self.guardar(rec)["ok"])

        # El farmaceutico verifica en SU cliente y manda el resultado
        self.assertTrue(admin.alta_farmaceutico(self.servidor, "farma", CONTRASENA))
        farmacia = Connection(self.servidor, self.publica_servidor)
        farmacia.enviar(self.servidor.login, username="farma", password=CONTRASENA)

        respuesta = farmacia.enviar(
            self.servidor.veredicto, id=rec["id"], resultado="OK"
        )
        self.assertTrue(respuesta["ok"])

        # El veredicto queda en el log con la cadena cuadrando
        ultima = db.get_log(self.servidor.conn)[-1]
        self.assertEqual(ultima["usuario"], "farma")
        self.assertIn("veredicto OK receta " + rec["id"], ultima["evento"])
        self.assertIsNone(self.servidor.verificar_log())

    # Y un medico no manda veredictos
    def test_medico_no_manda_veredictos(self):
        respuesta = self.medico.enviar(
            self.servidor.veredicto, id="lo-que-sea", resultado="OK"
        )

        self.assertFalse(respuesta["ok"])
        self.assertEqual(respuesta["error"], "solo un farmaceutico manda veredictos")

    # Mando dos veces el mismo cifrado a guardar_receta
    def test_receta_reenviada_replay(self):
        rec = self.receta_nueva()
        peticion = protocol.encode(
            {"receta": rec, "firma": self.firmar(rec), "cert": self.cert_pem}
        )

        # Cifro con el canal del medico
        cifrado = self.medico.canal.encrypt_message(peticion)

        # La primera vez entra
        self.servidor.guardar_receta(cifrado)

        # La copia, no
        with self.assertRaises(ReplayError):
            self.servidor.guardar_receta(cifrado)

        # Compruebo que solo hay una receta
        ana_id = db.get_user(self.servidor.conn, USUARIO)["id"]
        self.assertEqual(len(db.get_recetas_by_paciente(self.servidor.conn, ana_id)), 1)

    # Cambio un byte del tag antes de mandarlo
    def test_receta_manipulada_en_el_canal(self):
        rec = self.receta_nueva()
        peticion = protocol.encode(
            {"receta": rec, "firma": self.firmar(rec), "cert": self.cert_pem}
        )
        cifrado = self.medico.canal.encrypt_message(peticion)

        # Cambio el ultimo byte
        manipulado = bytearray(cifrado)
        manipulado[-1] ^= 0x01

        with self.assertRaises(InvalidTag):
            self.servidor.guardar_receta(bytes(manipulado))

        # Compruebo que la receta no se guardo
        self.assertFalse(db.receta_exists(self.servidor.conn, rec["id"]))

    # --- Juntos: el flujo completo de principio a fin (§2) ---

    # Altas de verdad por admin.py, sesion de medico, receta firmada,
    # historial del paciente, verificacion local del farmaceutico y su
    # veredicto; al final el log cuenta la historia entera y cuadra
    def test_flujo_completo(self):
        # El farmaceutico, dado de alta por admin.py como en la realidad
        self.assertTrue(admin.alta_farmaceutico(self.servidor, "farma", CONTRASENA))

        # La Dra. Luisa firma una receta para ana
        rec = self.receta_nueva()
        self.assertTrue(self.guardar(rec)["ok"])

        # Ana entra y ve su receta
        ana = Connection(self.servidor, self.publica_servidor)
        ana.enviar(self.servidor.login, username=USUARIO, password=CONTRASENA)
        recetas = ana.enviar(self.servidor.historial)["datos"]["recetas"]
        self.assertEqual(len(recetas), 1)
        self.assertEqual(recetas[0]["receta"], rec)
        ana.enviar(self.servidor.logout)

        # El farmaceutico pide el historial, verifica EN SU EQUIPO (§2.7) y
        # manda el veredicto
        farmacia = Connection(self.servidor, self.publica_servidor)
        farmacia.enviar(self.servidor.login, username="farma", password=CONTRASENA)
        respuesta = farmacia.enviar(self.servidor.historial, paciente=USUARIO)
        self.assertTrue(respuesta["ok"])
        item = respuesta["datos"]["recetas"][0]

        firma = base64.b64decode(item["firma"])
        ok, motivo = pharmacist.verificar_receta(
            item["receta"], firma, item["cert_pem"], self.ca_cert, USUARIO
        )
        self.assertEqual((ok, motivo), (True, ""))

        self.assertTrue(
            farmacia.enviar(self.servidor.veredicto, id=rec["id"], resultado="OK")["ok"]
        )

        # El log cuenta la historia entera, con la cadena cuadrando
        eventos = [fila["evento"] for fila in db.get_log(self.servidor.conn)]
        self.assertIn("alta_medico", eventos)
        self.assertIn("receta " + rec["id"], eventos)
        self.assertIn("historial de " + USUARIO, eventos)
        self.assertIn("veredicto OK receta " + rec["id"], eventos)
        self.assertIsNone(self.servidor.verificar_log())


class TestFarmacia(ServidorDePrueba):
    """pharmacist.verificar_receta: la verificacion local (§2.7).

    No habla con el servidor: consume lo mismo que consumira el CLI, la
    receta y su firma tal como llegan del historial, contra la CA local.
    El farmaceutico no se fia del servidor (§4.6)."""

    def setUp(self):
        super().setUp()
        # Un medico de pega: su certificado y su clave para firmar
        self.clave, cert_pem = self.cert_medico("28001")
        self.cert_pem = cert_pem.decode("utf-8")

    # --- Helpers ---

    def serie(self) -> int:
        cert = certificates.certificate_from_pem(self.cert_pem.encode("utf-8"))
        return cert.serial_number

    def receta_nueva(self, **cambios):
        rec = receta.new_receta(
            USUARIO,
            "luisa",
            self.serie(),
            "ibuprofeno",
            "600 mg",
            "cada 8 horas",
            (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
        )
        rec.update(cambios)
        return rec

    def verificar(self, rec, firma, paciente=USUARIO, ca_cert=None):
        return pharmacist.verificar_receta(
            rec,
            firma,
            self.cert_pem,
            ca_cert if ca_cert is not None else self.ca_cert,
            paciente,
        )

    # --- Verificaciones que pasan ---

    def test_receta_valida(self):
        rec = self.receta_nueva()
        firma = asymmetric.sign(self.clave, receta.canonical_json(rec))

        self.assertEqual(self.verificar(rec, firma), (True, ""))

    # --- Verificaciones que fallan, una por una (§2.7) ---

    # La firma de una receta pegada a otra: ambas validas por separado,
    # pero la firma no cuadra con lo que viaja
    def test_firma_de_otra_receta(self):
        rec_a = self.receta_nueva()
        firma_a = asymmetric.sign(self.clave, receta.canonical_json(rec_a))

        rec_b = self.receta_nueva()  # mismo medico, otro id: otra receta
        ok, motivo = self.verificar(rec_b, firma_a)

        self.assertFalse(ok)
        self.assertEqual(motivo, "firma no valida")

    # Certificado que no estaba en vigor en la fecha de emision: la
    # receta dice haberse emitido antes de que la CA firmara el titulo
    def test_cert_no_vigor_en_emision(self):
        rec = self.receta_nueva()
        rec["fecha_emision"] = (
            datetime.now(timezone.utc) - timedelta(days=1)
        ).isoformat()
        firma = asymmetric.sign(self.clave, receta.canonical_json(rec))

        ok, motivo = self.verificar(rec, firma)

        self.assertFalse(ok)
        self.assertIn("aún no válido", motivo)

    # La serie de la receta no es la del certificado presentado
    def test_serie_distinta_del_cert(self):
        rec = self.receta_nueva(serie_cert=42)
        firma = asymmetric.sign(self.clave, receta.canonical_json(rec))

        ok, motivo = self.verificar(rec, firma)

        self.assertFalse(ok)
        self.assertEqual(motivo, "la serie de la receta no coincide con el certificado")

    # La receta es de otro paciente distinto del que se pidio
    def test_receta_de_otro_paciente(self):
        rec = self.receta_nueva()
        firma = asymmetric.sign(self.clave, receta.canonical_json(rec))

        ok, motivo = self.verificar(rec, firma, paciente="luis")

        self.assertFalse(ok)
        self.assertEqual(motivo, "la receta es de otro paciente")

    # La dosis se cambia despues de firmar: misma historia que en el
    # servidor (prueba negativa 2), pero contada por el farmaceutico
    def test_dosis_cambiada_tras_firmar(self):
        rec = self.receta_nueva()
        firma = asymmetric.sign(self.clave, receta.canonical_json(rec))

        rec["dosis"] = "800 mg"
        ok, motivo = self.verificar(rec, firma)

        self.assertFalse(ok)
        self.assertEqual(motivo, "firma no valida")

    # Certificado de otra CA: el titulo no lo firmo esta notaria. La CA
    # falsa lleva SU nombre, que es el caso de "emisor desconocido"; si
    # usase el nombre de la nuestra, caeria en "firma no valida"
    def test_cert_de_otra_ca(self):
        otra_key, _ = asymmetric.generate_private_public_key()
        otro_ca = certificates.create_ca_certificate(otra_key, nombre="CA Malvada")

        rec = self.receta_nueva()
        firma = asymmetric.sign(self.clave, receta.canonical_json(rec))

        ok, motivo = self.verificar(rec, firma, ca_cert=otro_ca)

        self.assertFalse(ok)
        self.assertIn("emisor desconocido", motivo)

    # Receta bien firmada cuyo plazo ya vencio
    def test_receta_caducada(self):
        rec = self.receta_nueva()
        rec["fecha_caducidad"] = (
            datetime.now(timezone.utc) - timedelta(hours=1)
        ).isoformat()
        firma = asymmetric.sign(self.clave, receta.canonical_json(rec))

        ok, motivo = self.verificar(rec, firma)

        self.assertFalse(ok)
        self.assertEqual(motivo, "receta caducada")


if __name__ == "__main__":
    unittest.main()
