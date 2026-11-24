from common import protocol
from crypto_core import asymmetric, channel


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

    def enviar(self, metodo_servidor, **datos) -> dict:
        # Paso los datos (dict) a bytes
        peticion = protocol.encode(datos)

        # Cifro esos bytes con mi canal
        cifrado = self.canal.encrypt_message(peticion)

        # Llamo al metodo del server con el cifrado y me quedo con lo que devuelve
        respuesta_cifrada = metodo_servidor(cifrado)

        # Descifro la respuesta con mi canal: si esta repetida o tocada, salta el error
        respuesta = self.canal.decrypt_message(respuesta_cifrada)

        # Paso los bytes a dict y lo devuelvo: {ok, datos, error}
        return protocol.decode(respuesta)
