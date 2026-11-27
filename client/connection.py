import getpass
import logging
import os

from common import protocol
from crypto_core import asymmetric, channel

logger = logging.getLogger("docvault.client")

# El ancla de confianza: la publica del server copiada a mano al instalar (§2.1)
RUTA_CLAVE_SERVIDOR = os.path.join("client", "trust", "server_public.pem")


# Leo la publica del server de client/trust/; si falta o esta mal, aviso y devuelvo None
def leer_clave_servidor():
    # Si no esta el fichero, digo como arreglarlo y no sigo
    if not os.path.exists(RUTA_CLAVE_SERVIDOR):
        print(f"No encuentro la clave publica del servidor en {RUTA_CLAVE_SERVIDOR}")
        print("Copia server/data/server_public.pem en client/trust/")
        return None

    # Lo leo en binario: public_key_from_pem quiere bytes
    with open(RUTA_CLAVE_SERVIDOR, "rb") as f:
        contenido = f.read()

    # Paso el PEM a objeto; si esta vacio o corrupto salta ValueError
    try:
        return asymmetric.public_key_from_pem(contenido)
    except ValueError:
        print(f"El fichero {RUTA_CLAVE_SERVIDOR} no es una clave publica valida")
        return None


class Connection:
    def __init__(self, server, server_public_key):
        # Me guardo el server para mandarle las peticiones en enviar
        self.server = server

        # Saco mi par efimero y mi random (el hello)
        privada_efimera, hello = channel.client_hello()

        # Le mando el saludo al server y me quedo con su respuesta
        respuesta = server.handshake(hello)

        # Compruebo la firma con la publica del server de trust/: si no cuadra, HandshakeError y no sigo
        channel.verify_server_hello(server_public_key, hello, respuesta)

        # Calculo el secreto: mi privada efimera + la publica efimera del server
        yB = respuesta[: channel.TAMANO_Y]
        clave_server = asymmetric.public_key_from_bytes(yB)
        secreto = asymmetric.calculate_shared_secret(privada_efimera, clave_server)

        # Derivo las claves de sesion: secreto, mi random y el del server
        n_c = hello[channel.TAMANO_Y : channel.HELLO_LEN]
        n_s = respuesta[channel.TAMANO_Y : channel.REPLY_MIN]
        claves = channel.derive_session_keys(secreto, n_c, n_s)

        # Monto mi canal (lado cliente) y lo guardo
        self.canal = channel.client_channel(claves)
        logger.debug("handshake verificado: ECDH P-256, firma ECDSA P-256 con SHA-256, claves de sesion con HKDF-SHA256")

    def enviar(self, metodo_servidor, **datos) -> dict:
        # Paso los datos (dict) a bytes
        peticion = protocol.encode(datos)

        # Cifro esos bytes con mi canal
        cifrado = self.canal.encrypt_message(peticion)
        logger.debug("peticion cifrada: AES-256-GCM con clave de 256 bits")

        # Llamo al metodo del server con el cifrado y me quedo con lo que devuelve
        respuesta_cifrada = metodo_servidor(cifrado)

        # Descifro la respuesta con mi canal: si esta repetida o tocada, salta el error
        respuesta = self.canal.decrypt_message(respuesta_cifrada)
        logger.debug("respuesta descifrada: AES-256-GCM con clave de 256 bits")

        # Paso los bytes a dict y lo devuelvo: {ok, datos, error}
        return protocol.decode(respuesta)


# Hago login y compruebo que el rol es el de esta CLI; devuelvo el usuario si hay sesion, si no None
def login(conn, server, rol_esperado: str) -> str | None:
    # Pido usuario y contraseña; la contraseña no se ve al escribirla
    username = input("Usuario: ")
    password = getpass.getpass("Contraseña: ")

    # Lo mando por el canal: enviar cifra, llama al server y descifra
    respuesta = conn.enviar(server.login, username=username, password=password)

    # No me deja: enseño el error del server y no hay sesion
    if not respuesta["ok"]:
        print(f"Error: {respuesta['error']}")
        return None

    # Me deja pero no es mi rol: cierro su sesion en el server para no dejarla abierta
    rol = respuesta["datos"]["rol"]
    if rol != rol_esperado:
        conn.enviar(server.logout)
        print(f"Esta cuenta es de {rol}, no se puede usar en esta CLI")
        return None

    # Me deja y es mi rol: devuelvo el usuario, crear_receta lo necesita para el campo medico
    return username
