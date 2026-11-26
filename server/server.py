import argparse
import base64
import getpass
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag

from common import protocol, validation
from common.receta import canonical_json, validate_receta
from crypto_core import (
    asymmetric,
    certificates,
    channel,
    hashing,
    key_manager,
    symmetric,
)
from crypto_core.channel import HandshakeError, SecureChannel
from server import db

# Log de depuracion: algoritmo y longitud de clave, nunca claves, contrasenas
# ni datos de recetas. Apagado salvo DOCVAULT_DEBUG=1 (server/__init__.py)
logger = logging.getLogger("docvault.server")

# ==================== Rutas y constantes ====================

# Todo se lanza desde la raiz con python -m (§9). server/data/ y server/trust/
# estan en .gitignore: ni la base de datos ni nada de claves se sube al repo
CARPETA_DATA = os.path.join("server", "data")
RUTA_DB = os.path.join(CARPETA_DATA, "docvault.db")
RUTA_CLAVE_PUBLICA = os.path.join(CARPETA_DATA, "server_public.pem")
RUTA_CERT_CA = os.path.join("server", "trust", "ca_cert.pem")

MENSAJE_TRUST = (
    "Copia server/data/server_public.pem en client/trust/: la leen todas las "
    "CLIs para verificar al servidor en el handshake"
)

# Login (§2.4): 5 fallos, 5 minutos de bloqueo y siempre el mismo error (constante)
MAX_INTENTOS = 5
SEGUNDOS_BLOQUEO = 5 * 60
ERROR_LOGIN = "usuario o contraseña incorrectos"

# Recetas (§2.5): la fecha de emision tiene que ser la actual, con este margen
# de relojes desajustados a ambos lados
MARGEN_EMISION = 5 * 60


# ==================== init: instalar el servidor (una sola vez) ====================


# Crea la base de datos con las tres filas de claves_servidor (§5): la sal de
# la contraseña maestra (fila "maestra"), la DEK envuelta (fila "dek") y la
# clave privada de firma cifrada (fila "firma_servidor"). Y exporta la clave
# publica para client/trust/. Devuelve False si ya habia un servidor: no se
# pisa nunca sin querer
def init_server(
    db_path: str, export_path: str, master_password: str, **argon_params
) -> bool:
    conn = db.connect(db_path)
    db.create_schema(conn)

    if db.get_server_key(conn, "maestra") is not None:
        print("Ya hay un servidor inicializado en " + db_path)
        print("Si de verdad quieres regenerarlo, borra la base de datos a mano")
        conn.close()
        return False

    # La sal de la contraseña maestra: se guarda tal cual, no es secreta.
    # Sin la contraseña no sirve de nada tenerla
    sal = hashing.generate_salt()

    # El secreto maestro y las tres claves que salen de el con HKDF
    secreto = key_manager.derive_master_secret(master_password, sal, **argon_params)
    claves = key_manager.derive_server_keys(secreto)

    # La DEK es aleatoria y NUNCA se guarda en claro: envuelta con storage_kek.
    # Cambiar la contraseña maestra solo obliga a reenvolverla, las recetas no
    # se tocan (envelope encryption, §4.2)
    dek = symmetric.generate_key()
    dek_envuelta = key_manager.wrap_dek(dek, claves["storage_kek"])

    # El par de firma del handshake: la privada cifrada con la clave "keystore"
    signing_key, signing_public = asymmetric.generate_private_public_key()
    firma_cifrada = key_manager.protect_private_key(signing_key, claves["keystore"])

    # Las tres filas de claves_servidor (§5)
    db.save_server_key(conn, "maestra", sal, b"", b"")
    db.save_server_key(conn, "dek", b"", dek_envuelta["nonce"], dek_envuelta["cifrado"])
    db.save_server_key(
        conn,
        "firma_servidor",
        b"",
        firma_cifrada["nonce"],
        firma_cifrada["cifrado"],
    )

    # La clave publica del servidor, para copiarla a client/trust/ (§2.1)
    os.makedirs(os.path.dirname(export_path), exist_ok=True)
    with open(export_path, "wb") as f:
        f.write(asymmetric.public_key_to_pem(signing_public))

    logger.debug(
        "init: contrasena maestra derivada con Argon2id; claves con HKDF-SHA256; "
        "DEK de 256 bits envuelta con AES-256-GCM; par de firma ECDSA P-256"
    )

    conn.close()
    return True


# ==================== Server: el servidor cargado en cada CLI ====================


class Server:
    """El servidor de DocVault cargado en el proceso de cada CLI (§6).

    Tras load(), en memoria estan la DEK, la clave de firma y la clave HMAC
    del log. En disco no hay nada utilizable sin la contraseña maestra:
    la comprobacion de la contraseña es desarrollar la DEK y ver si el tag
    cuadra (§4.7), sin guardar ningun hash de ella.
    """

    def __init__(self, conn, dek, signing_key, log_key, ca_cert, argon_params=None):
        self.conn = conn
        self.dek = dek
        self.signing_key = signing_key
        self.log_key = log_key
        self.ca_cert = ca_cert
        # Argon2id de los usuarios: los mismos en alta y login; vacio = los del diseño (§4.1)
        self.argon_params = argon_params or {}
        # Un canal y una sesion a la vez: no existen hasta el handshake y el login
        self.canal: SecureChannel | None = None
        self.sesion: dict | None = None

    # password=None se pide por teclado: el parametro existe para que los
    # tests se la pasen sin necesidad de getpass
    @classmethod
    def load(
        cls,
        db_path: str,
        password: str | None = None,
        ca_cert_path: str | None = None,
        **argon_params,
    ) -> "Server":
        if password is None:
            password = getpass.getpass("Contraseña maestra: ")
        if ca_cert_path is None:
            ca_cert_path = RUTA_CERT_CA

        conn = db.connect(db_path)
        # Asegura que las tablas existen: sobre un servidor ya montado es un
        # no-op (IF NOT EXISTS), y sobre una base de datos vacia evita el
        # sqlite3.OperationalError del SELECT contra una tabla que no existe
        db.create_schema(conn)

        # Las tres filas que dejo init
        maestra = db.get_server_key(conn, "maestra")
        fila_dek = db.get_server_key(conn, "dek")
        fila_firma = db.get_server_key(conn, "firma_servidor")

        if maestra is None or fila_dek is None or fila_firma is None:
            print("No hay ningun servidor inicializado en " + db_path)
            print("Ejecuta primero: python -m server.server init")
            conn.close()
            sys.exit(1)

        # Las mismas derivaciones que hizo init, con la sal guardada
        secreto = key_manager.derive_master_secret(
            password, maestra["sal"], **argon_params
        )
        claves = key_manager.derive_server_keys(secreto)

        # La comprobacion de la contraseña maestra: si no es la buena, la KEK
        # sale distinta y el tag de la DEK envuelta no cuadra (InvalidTag).
        # No hay ningun hash de la contraseña en ningun sitio
        try:
            dek = key_manager.unwrap_dek(fila_dek, claves["storage_kek"])
            signing_key = key_manager.unprotect_private_key(
                fila_firma, claves["keystore"]
            )
        except InvalidTag:
            print("Contraseña maestra incorrecta: el servidor no puede arrancar")
            conn.close()
            sys.exit(1)

        # El certificado de la CA de server/trust/: con el se verificaran los
        # certificados de los medicos (admin.py y guardar_receta, §2.3 y §2.5)
        try:
            with open(ca_cert_path, "rb") as f:
                ca_cert = certificates.certificate_from_pem(f.read())
        except OSError:
            print("No se encuentra el certificado de la CA en " + ca_cert_path)
            print("Copia ca/data/ca_cert.pem a server/trust/ (§6)")
            conn.close()
            sys.exit(1)

        logger.debug(
            "servidor arrancado: DEK de 256 bits desenvuelta; clave de firma "
            "ECDSA P-256 descifrada; log encadenado con HMAC-SHA256"
        )

        return cls(conn, dek, signing_key, claves["log_hmac"], ca_cert, argon_params)

    def handshake(self, hello: bytes) -> bytes:
        # Devuelve la privada efimera y la respuesta para el cliente
        privada_efimera, respuesta = channel.server_hello(self.signing_key, hello)

        # Troceo el hello: publica del cliente (bytes 0 a 64) y su random (bytes 65 a 96)
        yA = hello[: channel.TAMANO_Y]
        n_c = hello[channel.TAMANO_Y : channel.HELLO_LEN]

        # Paso la publica del cliente de bytes a objeto
        clave_cliente = asymmetric.public_key_from_bytes(yA)

        # Saco el random del servidor de la respuesta (bytes 65 a 96)
        n_s = respuesta[channel.TAMANO_Y : channel.REPLY_MIN]

        # Calculo el secreto compartido: privada efimera + publica del cliente
        secreto = asymmetric.calculate_shared_secret(privada_efimera, clave_cliente)

        # Derivo las claves de sesion: secreto, random del cliente y random del servidor
        claves = channel.derive_session_keys(secreto, n_c, n_s)

        # Monti el canal del servidor con esas claves y guardarlo
        self.canal = channel.server_channel(claves)

        logger.debug(
            "handshake: ECDHE P-256; firma del servidor ECDSA P-256; claves "
            "de sesion con HKDF-SHA256; canal AES-256-GCM con contador"
        )

        # Vacio la sesion: canal nuevo, nadie ha hecho login
        self.sesion = None

        # Devuelvo la respuesta tal cual
        return respuesta

    def _descifrar(self, cifrado: bytes) -> dict:
        # Sin handshake no hay canal: error claro en vez de un AttributeError
        if self.canal is None:
            raise HandshakeError("no hay canal: falta hacer el handshake")

        # Descifro con mi canal: si esta repetido o tocado, salta el error
        mensaje = self.canal.decrypt_message(cifrado)

        # Paso los bytes a dict y lo devuelvo
        return protocol.decode(mensaje)

    def _responder(
        self, ok: bool, datos: dict | None = None, error: str | None = None
    ) -> bytes:
        # Sin handshake no hay canal: error claro en vez de un AttributeError
        if self.canal is None:
            raise HandshakeError("no hay canal: falta hacer el handshake")

        # Monto la respuesta {ok, datos, error}, ya sale en bytes
        respuesta = protocol.make_response(ok, datos, error)

        # La cifro con mi canal y la devuelvo
        return self.canal.encrypt_message(respuesta)

    def _requiere_rol(self, *roles: str) -> bool:
        # Sin sesion nadie ha hecho login: no
        if self.sesion is None:
            return False

        # Miro el rol de la sesion (esta en la BD):
        if self.sesion["rol"] in roles:  # noqa: SIM103
            return True

        # Si no es ninguno de los permitidos devuelve False
        return False

    def registro(self, cifrado: bytes) -> bytes:
        # Abro la peticion: username y password
        peticion = self._descifrar(cifrado)
        username = peticion.get("username")
        password = peticion.get("password")

        # El cliente no es de fiar: si falta algo o no es texto, no sigo
        if not isinstance(username, str) or not isinstance(password, str):
            return self._responder(False, error="peticion mal formada")

        # Compruebo el nombre

        if not validation.check_username(username):
            return self._responder(
                False,
                error="nombre de usuario no valido: de 3 a 32 caracteres, "
                "solo minusculas, digitos y '_'",
            )

        # Compruebo la politica aunque la CLI ya lo haga: el cliente se puede saltar
        fallos = validation.check_password_policy(password)
        if fallos:
            return self._responder(
                False, error="contraseña no valida: " + ", ".join(fallos)
            )

        # Compruebo que no existe ya
        if db.get_user(self.conn, username) is not None:
            return self._responder(False, error="ese nombre de usuario ya existe")

        # Genero una sal solo para este usuario y calculo el hash con Argon2id
        sal = hashing.generate_salt()
        hash_password = hashing.derive_key_from_password(
            password, sal, **self.argon_params
        )

        # Lo guardo siempre como paciente: medicos y farmaceuticos solo por admin.py
        db.create_user(self.conn, username, "paciente", sal, hash_password)

        return self._responder(True)

    def login(self, cifrado: bytes) -> bytes:
        # Abro la peticion: username y password
        peticion = self._descifrar(cifrado)
        username = peticion.get("username")
        password = peticion.get("password")

        # El cliente no es de fiar: si falta algo o no es texto, no sigo
        if not isinstance(username, str) or not isinstance(password, str):
            return self._responder(False, error="peticion mal formada")

        # Busco al usuario: si no existe, el mismo error que con la contraseña mal
        usuario = db.get_user(self.conn, username)
        if usuario is None:
            return self._responder(False, error=ERROR_LOGIN)

        ahora = time.time()
        intentos = usuario["intentos"]
        bloqueado_hasta = usuario["bloqueado_hasta"]

        # Miro el bloqueo
        if bloqueado_hasta is not None:
            # Aun no ha pasado: ni miro la contraseña, ni la buena vale
            if ahora < bloqueado_hasta:
                return self._responder(False, error=ERROR_LOGIN)

            # Ya paso: quito el bloqueo y los intentos vuelven a cero
            intentos = 0
            bloqueado_hasta = None

        # Compruebo la contraseña en tiempo constante, con los mismos parametros de Argon2id que en el alta
        if not hashing.verify_password(
            password, usuario["salt"], usuario["hash_password"], **self.argon_params
        ):
            # Fallo: sumo un intento y al quinto bloqueo 5 minutos
            intentos += 1
            if intentos >= MAX_INTENTOS:
                bloqueado_hasta = ahora + SEGUNDOS_BLOQUEO
            db.update_login_state(self.conn, usuario["id"], intentos, bloqueado_hasta)
            return self._responder(False, error=ERROR_LOGIN)

        # Acierto: intentos a cero, sin bloqueo
        db.update_login_state(self.conn, usuario["id"], 0, None)

        # La sesion la pongo yo con lo de la BD, nunca con lo que mande el cliente
        self.sesion = {
            "usuario": usuario["username"],
            "id": usuario["id"],
            "rol": usuario["rol"],
        }

        return self._responder(True, {"rol": usuario["rol"]})

    def logout(self, cifrado: bytes) -> bytes:
        # Abro la peticion aunque no traiga datos: compruebo que viene del cliente de verdad
        self._descifrar(cifrado)

        # Cifro la respuesta ahora, mientras todavia tengo canal
        respuesta = self._responder(True)

        # Borro la sesion: nadie hereda el rol
        self.sesion = None

        # Borro el canal: para volver a entrar hace falta un handshake nuevo
        self.canal = None

        # Devuelvo la respuesta, que ya va cifrada
        return respuesta

    # ==================== Log encadenado (§4.4) ====================

    def _log(self, usuario: str, evento: str) -> None:
        """Apunta un evento en el log con su HMAC encadenado.

        Todo va dentro de un BEGIN IMMEDIATE: como puede haber varias CLIs
        abiertas, cada una con su Server sobre la misma base de datos, leer
        el ultimo HMAC y escribir la entrada tiene que ser atomico. Sin la
        transaccion, dos procesos leian el mismo "ultimo" y encadenaban cada
        uno por su cuenta: la cadena se romperia sola, sin ningun ataque.
        """
        fecha = datetime.now(timezone.utc).isoformat()

        self.conn.execute("BEGIN IMMEDIATE")
        try:
            # El ultimo HMAC de la cadena, o el genesis si el log esta vacio
            fila = self.conn.execute(
                "SELECT hmac FROM log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            anterior = fila["hmac"] if fila is not None else hashing.GENESIS_HMAC

            # La entrada que se encadena: fecha || usuario || evento en UTF-8.
            # verify_chain la rearma igual desde lo que guarda la base de datos
            entrada = (
                fecha.encode("utf-8")
                + usuario.encode("utf-8")
                + evento.encode("utf-8")
            )
            nuevo_hmac = hashing.chain_hmac(self.log_key, entrada, anterior)

            db.add_log_entry(self.conn, fecha, usuario, evento, nuevo_hmac)
            self.conn.execute("COMMIT")
            logger.debug(
                "log encadenado: HMAC-SHA256 sobre fecha||usuario||evento"
            )
        except Exception:
            # Si algo falla, la entrada no se escribe a medias: la cadena queda
            # tal como estaba
            self.conn.execute("ROLLBACK")
            raise

    def verificar_log(self) -> int | None:
        """Comprueba la cadena del log entera: el indice de la primera
        entrada rota, o None si todo cuadra (para admin y los tests)."""
        entradas = db.get_log(self.conn)
        pares = []
        for fila in entradas:
            entrada = (
                fila["fecha"].encode("utf-8")
                + fila["usuario"].encode("utf-8")
                + fila["evento"].encode("utf-8")
            )
            pares.append((entrada, fila["hmac"]))
        return hashing.verify_chain(self.log_key, pares)

    # ==================== Recetas cifradas (§4.2, §5) ====================

    # Cifro {receta, firma} con la DEK y lo guardo; la receta ya viene verificada
    def _guardar_cifrada(
        self, receta: dict, firma: bytes, paciente_id: int, medico_id: int
    ) -> None:
        # Pongo la firma al lado de la receta, no dentro, y en base64 porque JSON no admite bytes
        paquete = {
            "receta": receta,
            "firma": base64.b64encode(firma).decode("ascii"),
        }
        datos = json.dumps(paquete).encode("utf-8")

        # Ato el cifrado a su receta y su paciente: si lo mueven, el tag falla
        aad = (receta["id"] + receta["paciente"]).encode("utf-8")

        # Cifro con la DEK, el nonce lo saca encrypt
        enc = symmetric.encrypt(self.dek, datos, aad)

        # Guardo la fila: add_receta junta ciphertext || tag
        db.add_receta(
            self.conn,
            receta["id"],
            paciente_id,
            medico_id,
            enc,
            receta["fecha_emision"],
        )

        logger.debug("receta guardada: AES-256-GCM con clave de 256 bits y AAD id||paciente")

    # Descifro las recetas de un paciente; las que no cuadran salen como corruptas
    def _cargar_recetas(self, paciente_id: int, username: str) -> list[dict]:
        recetas = []
        filas = db.get_recetas_by_paciente(self.conn, paciente_id)

        for fila in filas:
            # Monto la AAD con lo que sé yo, nunca con lo que viene en el cifrado
            aad = (fila["id"] + username).encode("utf-8")

            # Si la han tocado o movido, el tag falla: la marco y sigo con las demás
            try:
                datos = symmetric.decrypt(
                    self.dek, fila["nonce"], fila["ciphertext"], fila["tag"], aad
                )
            except InvalidTag:
                logger.warning(
                    "tag AES-GCM invalido al leer el historial: registro marcado como corrupto"
                )
                recetas.append({"id": fila["id"], "corrupta": True})
                continue

            # Separo receta y firma, y la firma vuelve a bytes
            paquete = json.loads(datos)
            firma = base64.b64decode(paquete["firma"])

            logger.debug("receta descifrada al leer: AES-256-GCM con clave de 256 bits")

            recetas.append(
                {
                    "id": fila["id"],
                    "medico_id": fila["medico_id"],
                    "receta": paquete["receta"],
                    "firma": firma,
                }
            )

        return recetas

    # Devuelvo el historial de un paciente según quién lo pida (§1.3, §2.6)
    def historial(self, cifrado: bytes) -> bytes:
        peticion = self._descifrar(cifrado)

        # Decido el paciente con el rol de la sesión, nunca con lo que mande el cliente
        if self._requiere_rol("paciente"):
            # El paciente solo ve el suyo: ignoro lo que haya mandado
            username = self.sesion["usuario"]
        elif self._requiere_rol("medico", "farmaceutico"):
            username = peticion.get("paciente")
            if not isinstance(username, str):
                return self._responder(False, error="peticion mal formada")
        else:
            return self._responder(False, error="no tienes permiso")

        # Compruebo que existe
        paciente = db.get_user(self.conn, username)
        if paciente is None:
            return self._responder(False, error="ese paciente no existe")

        # Y que es paciente, no otro médico o farmacéutico (mismo error)
        if paciente["rol"] != "paciente":
            return self._responder(False, error="ese paciente no existe")

        recetas = self._cargar_recetas(paciente["id"], username)
        respuesta = []

        for receta in recetas:
            # La corrupta sale tal cual, sin nada de su contenido
            if receta.get("corrupta"):
                respuesta.append(receta)
                continue

            item = {
                "id": receta["id"],
                "receta": receta["receta"],
            }

            # Al farmacéutico le paso firma y certificado para que verifique él (§2.7)
            if self.sesion["rol"] == "farmaceutico":
                firma = base64.b64encode(receta["firma"]).decode("ascii")
                item["firma"] = firma

                cert = db.get_certificate(self.conn, receta["medico_id"])
                if cert is not None:
                    item["cert_pem"] = cert["cert_pem"]
                else:
                    item["cert_pem"] = None

            respuesta.append(item)

        # Apunto quién consulta y de qué paciente
        self._log(self.sesion["usuario"], "historial de " + username)

        return self._responder(True, {"recetas": respuesta})

    # ==================== Alta de receta y veredicto (§2.5, §2.7) ====================

    def guardar_receta(self, cifrado: bytes) -> bytes:
        peticion = self._descifrar(cifrado)

        # Solo un medico crea recetas (§1.3): ni paciente ni farmaceutico
        if not self._requiere_rol("medico"):
            return self._responder(False, error="solo un medico puede crear recetas")

        receta = peticion.get("receta")
        firma_b64 = peticion.get("firma")
        cert_pem = peticion.get("cert")

        # La firma viaja en base64: JSON no admite bytes (§2.5)
        if (
            not isinstance(receta, dict)
            or not isinstance(firma_b64, str)
            or not isinstance(cert_pem, str)
        ):
            return self._responder(False, error="peticion mal formada")

        try:
            firma = base64.b64decode(firma_b64)
        except ValueError:
            return self._responder(False, error="peticion mal formada")

        # Antes de guardar, las seis comprobaciones de §2.5. Este es el unico
        # camino: no hay un "comprobar" publico aparte que un cliente
        # modificado pueda saltarse
        motivo = self._verificar_receta(receta, firma, cert_pem)
        if motivo is not None:
            return self._responder(False, error=motivo)

        logger.debug(
            "receta aceptada: certificado X.509 de la CA verificado; firma "
            "verificada con ECDSA P-256 (SHA-256)"
        )

        # Todo cuadra: cifrada al nombre del paciente y apuntada en el log
        paciente = db.get_user(self.conn, receta["paciente"])
        self._guardar_cifrada(receta, firma, paciente["id"], self.sesion["id"])
        self._log(self.sesion["usuario"], "receta " + receta["id"])

        return self._responder(True)

    def _verificar_receta(self, receta: dict, firma: bytes, cert_pem: str) -> str | None:
        """Las seis comprobaciones de §2.5. Devuelve el motivo del rechazo, o
        None si la receta se acepta. Privado: solo lo llama guardar_receta."""
        # 1. El certificado es de nuestra CA y esta en vigor
        try:
            cert = certificates.certificate_from_pem(cert_pem.encode("utf-8"))
            certificates.verify_certificate(cert, self.ca_cert)
        except ValueError:
            return "el certificado no es PEM valido"
        except certificates.CertificateError as motivo:
            return "certificado rechazado: " + str(motivo)

        # 2. Es el certificado de ESTA cuenta: el numero de serie tiene que
        # ser el que hay en la BD para el medico de la sesion. Y la receta
        # habla del mismo medico y del mismo certificado
        cert_cuenta = db.get_certificate(self.conn, self.sesion["id"])
        if cert_cuenta is None:
            return "tu cuenta no tiene certificado"
        if str(cert.serial_number) != cert_cuenta["serie"]:
            return "el certificado no es el de tu cuenta"
        if receta.get("medico") != self.sesion["usuario"]:
            return "la receta lleva otro medico distinto de la sesion"
        if str(receta.get("serie_cert")) != cert_cuenta["serie"]:
            return "la serie de la receta no coincide con tu certificado"

        # 3. La forma: los nueve campos y las fechas legibles con zona.
        # Esto va antes de mirar receta["id"] o receta["paciente"], que
        # podrian ni existir
        try:
            validate_receta(receta)
        except ValueError as motivo:
            return "receta invalida: " + str(motivo)

        # 4. La firma del medico sobre el JSON canonico. Un solo byte
        # cambiado (la dosis, por ejemplo) y deja de cuadrar
        if not asymmetric.check_sign(cert.public_key(), canonical_json(receta), firma):
            return "firma no valida"

        # 5. El ID no se ha usado ya: reenviar la misma receta no la duplica
        if db.receta_exists(self.conn, receta["id"]):
            return "ya existe una receta con ese id"

        # 6. El paciente existe y su rol es paciente
        paciente = db.get_user(self.conn, receta["paciente"])
        if paciente is None or paciente["rol"] != "paciente":
            return "el paciente de la receta no existe"

        # Y la fecha de emision es la actual: una receta antigua no se
        # reutiliza, con margen para relojes desajustados. La caducidad
        # posterior a la emision ya la comprobo validate_receta
        emision = datetime.fromisoformat(receta["fecha_emision"])
        ahora = datetime.now(timezone.utc)
        if abs((ahora - emision).total_seconds()) > MARGEN_EMISION:
            return "la fecha de emision no es actual"

        return None

    def veredicto(self, cifrado: bytes) -> bytes:
        peticion = self._descifrar(cifrado)

        # Solo el farmaceutico verifica en su cliente y manda el resultado (§2.7)
        if not self._requiere_rol("farmaceutico"):
            return self._responder(False, error="solo un farmaceutico manda veredictos")

        id_receta = peticion.get("id")
        resultado = peticion.get("resultado")

        if not isinstance(id_receta, str) or not isinstance(resultado, str):
            return self._responder(False, error="peticion mal formada")

        # Quien verifico, que receta y con que resultado, al log encadenado
        self._log(
            self.sesion["usuario"],
            "veredicto " + resultado + " receta " + id_receta,
        )

        return self._responder(True)


# ==================== CLI ====================


def main():
    parser = argparse.ArgumentParser(
        prog="python -m server.server",
        description="Servidor de DocVault. Las CLIs lo cargan en su proceso (§6)",
    )
    comandos = parser.add_subparsers(dest="comando", required=True)

    comandos.add_parser(
        "init", help="Instala el servidor: contrasena maestra, DEK y claves de firma"
    )

    args = parser.parse_args()

    if args.comando == "init":
        contrasena = getpass.getpass("Contraseña maestra: ")
        repeticion = getpass.getpass("Repite la contraseña maestra: ")
        if contrasena != repeticion:
            print("Las contraseñas no coinciden: el servidor no se ha instalado")
            sys.exit(1)

        if init_server(RUTA_DB, RUTA_CLAVE_PUBLICA, contrasena):
            print("Servidor instalado: base de datos en " + RUTA_DB)
            print("Clave publica exportada a " + RUTA_CLAVE_PUBLICA)
            print(MENSAJE_TRUST)
        else:
            sys.exit(1)


if __name__ == "__main__":
    main()
