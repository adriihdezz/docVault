import os

from cryptography.hazmat.primitives.asymmetric import ec

from crypto_core import asymmetric, hashing, symmetric

# ==================== Constantes del protocolo (§4.5) ====================

# Etiqueta de protocolo y version: va al principio del transcript firmado,
# para que una firma de una version del protocolo no valga en otra
PROTOCOL_LABEL = b"DocVault-v1"

# Tamanos fijos: claves publicas en SEC1 sin comprimir (65 bytes) y nonces
# de 32 bytes. Con todo de tamano fijo, las concatenaciones solo se pueden
# leer de una forma y no hacen falta separadores
TAMANO_Y = 65
TAMANO_NONCE = 32

# client_hello = yA || N_C (97 bytes)
HELLO_LEN = TAMANO_Y + TAMANO_NONCE

# reply = yB || N_S || firma: lo minimo antes de la firma son otros 97 bytes
REPLY_MIN = TAMANO_Y + TAMANO_NONCE


class HandshakeError(Exception):
    """El servidor no es quien dice ser: el handshake no verifica."""


class ReplayError(Exception):
    """Llega un mensaje con un contador distinto del esperado: repetido o desordenado."""


# ==================== Transcript del handshake (§4.5) ====================


# El acta del encuentro: lo unico que firma el servidor
def transcript(yA: bytes, yB: bytes, n_c: bytes, n_s: bytes) -> bytes:
    return PROTOCOL_LABEL + yA + yB + n_c + n_s


# ==================== Inicio del handshake (§4.5, pasos 1 y 2) ====================


# Saludo del cliente: par efimero ECDH (nuevo en cada conexion, se tira al
# acabar, secreto hacia adelante) y nonce de 32 bytes
def client_hello() -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    private_key, public_key = asymmetric.generate_private_public_key()

    yA = asymmetric.public_key_to_bytes(public_key)  # 65 bytes, SEC1
    n_c = os.urandom(TAMANO_NONCE)

    # Lo que el cliente le pasa al servidor: yA || N_C, 97 bytes crudos
    return private_key, yA + n_c


# Respuesta del servidor: genera su par efimero, firma el transcript con su
# clave a LARGO PLAZO (la que el cliente tiene en trust/) y devuelve
# yB || N_S || firma
def server_hello(
    server_signing_key: ec.EllipticCurvePrivateKey, hello: bytes
) -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    # Datos malformados se rechazan antes de parsear nada
    if len(hello) != HELLO_LEN:
        raise ValueError(
            "hello tiene que medir 97 bytes (yA de 65 + N_C de 32), "
            "ha medido " + str(len(hello))
        )

    yA = hello[:TAMANO_Y]
    n_c = hello[TAMANO_Y:]

    # Par efimero del servidor y su nonce
    private_key, public_key = asymmetric.generate_private_public_key()
    yB = asymmetric.public_key_to_bytes(public_key)
    n_s = os.urandom(TAMANO_NONCE)

    # La firma sobre el acta, con la clave de largo plazo del servidor
    firma = asymmetric.sign(server_signing_key, transcript(yA, yB, n_c, n_s))

    return private_key, yB + n_s + firma


# ==================== Verificacion del servidor (§4.5, paso 3) ====================


# El cliente comprueba que la respuesta la firmo de verdad el servidor cuya
# clave publica tiene en trust/. Si todo cuadra no devuelve nada; si no,
# HandshakeError y quien llama corta la conexion sin seguir
def verify_server_hello(
    server_public_key: ec.EllipticCurvePublicKey, hello: bytes, reply: bytes
) -> None:
    # reply = yB || N_S || firma: sin los primeros 97 bytes no hay ni que cortar
    if len(reply) < REPLY_MIN:
        raise HandshakeError("respuesta del servidor demasiado corta")

    # El cliente rearma el acta con su propio hello (el yA y N_C que el envio)
    # y los yB y N_S que vienen en la respuesta
    yA = hello[:TAMANO_Y]
    n_c = hello[TAMANO_Y:]
    yB = reply[:TAMANO_Y]
    n_s = reply[TAMANO_Y:REPLY_MIN]
    firma = reply[REPLY_MIN:]

    acta = transcript(yA, yB, n_c, n_s)

    # Solo la clave privada del servidor de verdad firma un acta asi.
    # Un servidor falso firma con otra clave y no verifica; una respuesta
    # vieja trae una firma buena pero de otros N_C y N_S, y tampoco cuadra
    if not asymmetric.check_sign(server_public_key, acta, firma):
        raise HandshakeError("la firma del servidor no verifica")


# ==================== Claves de sesion (§4.5, paso 4) ====================


# Del secreto ECDH (igual en los dos lados) salen las claves del canal:
# clave y IV distintos para cada sentido. Un solo HKDF de 88 bytes,
# sal = los nonces de los dos (las claves quedan atadas a ESTE handshake)
# e info = "channel" (separacion de dominios, como storage-kek o log-hmac)
def derive_session_keys(shared_secret: bytes, n_c: bytes, n_s: bytes) -> dict:
    derivado = hashing.hkdf_derive(shared_secret, n_c + n_s, b"channel", length=88)

    return {
        "c2s_key": derivado[0:32],  # cliente -> servidor
        "c2s_iv": derivado[32:44],
        "s2c_key": derivado[44:76],  # servidor -> cliente
        "s2c_iv": derivado[76:88],
    }


# ==================== Canal cifrado (§4.5, paso 5) ====================

# Tamanos del formato de cada mensaje del canal:
# mensaje = contador (8) || ciphertext || tag (16)
# AAD     = longitud (4) || contador (8)
# El nonce de GCM mide 12, asi que el contador se pasa a 12 bytes para el XOR con el IV
TAMANO_CONTADOR = 8
TAMANO_LONGITUD = 4
TAMANO_TAG = 16
TAMANO_IV = 12


class SecureChannel:
    """Cifra los mensajes que se envian y descifra los que se reciben en una conexion.
    Cada sentido tiene su clave y su IV (salen de derive_session_keys) y su
    propio contador, que empieza en 0. nonce = IV xor contador.
    """

    def __init__(
        self, send_key: bytes, send_iv: bytes, recv_key: bytes, recv_iv: bytes
    ):
        self.send_key = send_key
        self.recv_key = recv_key
        self.send_iv = send_iv
        self.recv_iv = recv_iv
        self.send_counter: int = 0
        self.recv_counter: int = 0

    def encrypt_message(self, plaintext: bytes) -> bytes:
        """Cifra un mensaje con la clave de envio y devuelve contador || ciphertext || tag."""
        # Genero el nonce ---> send_iv xor contador
        nonce = (int.from_bytes(self.send_iv, "big") ^ self.send_counter).to_bytes(
            TAMANO_IV, "big"
        )
        # Preparo los AAD --->  longitud del paquete entero (8+len(plaintext)+16 ---> ocupa 4 bytes) || contador (8 bytes)
        longitud = TAMANO_CONTADOR + len(plaintext) + TAMANO_TAG
        contador_bytes = self.send_counter.to_bytes(TAMANO_CONTADOR, "big")
        aad = longitud.to_bytes(TAMANO_LONGITUD, "big") + contador_bytes

        # Cifro el mensaje
        resultado = symmetric.encrypt_with_nonce(self.send_key, nonce, plaintext, aad)

        # Aumento el contador de envio
        self.send_counter += 1

        # Devuelvo el paquete: contador (8 bytes) || ciphertext || tag , el nonce no va: el receptor lo recalcula
        return contador_bytes + resultado["ciphertext"] + resultado["tag"]

    def decrypt_message(self, message: bytes) -> bytes:
        """Comprueba el contador, descifra con la clave de recepcion y devuelve el texto."""
        # Separo el contador (primeros 8 bytes) del resto (ciphertext || tag)
        contador_bytes = message[:TAMANO_CONTADOR]
        contador = int.from_bytes(contador_bytes, "big")

        # Si el contador no es self.recv_counter -> ReplayError, ANTES de descifrar
        if contador != self.recv_counter:
            raise ReplayError(
                f"Se esperaba el mensaje numero {self.recv_counter} y ha llegado el mensaje numero {contador}"
            )

        # Saco el nonce = recv_iv xor contador (12 bytes), igual que el emisor con send_iv
        nonce = (int.from_bytes(self.recv_iv, "big") ^ contador).to_bytes(
            TAMANO_IV, "big"
        )

        # Rearmo los AAD ---> len(message) (4 bytes) || contador (8 bytes)
        aad = len(message).to_bytes(TAMANO_LONGITUD, "big") + contador_bytes

        # Separo ciphertext (lo del medio) y tag (los ultimos 16)
        ciphertext = message[TAMANO_CONTADOR:-TAMANO_TAG]
        tag = message[-TAMANO_TAG:]

        # Descifro con la clave de recepcion
        plaintext = symmetric.decrypt(self.recv_key, nonce, ciphertext, tag, aad)

        # Subo el contador de recepcion cuando todo ha ido bien
        self.recv_counter += 1

        return plaintext


# ==================== Canales de cada lado (§4.5, paso 5) ====================


# Las claves de sesion son una direccion cada una: cada lado ENVIA con su
# clave y su IV, y RECIBE con los del sentido contrario. Cruzarlas bien aqui
# es lo que hace que un mensaje reflejado al que lo envio no descifre
def client_channel(keys: dict) -> SecureChannel:
    # El cliente envia con las de cliente->servidor y recibe con las otras
    return SecureChannel(
        keys["c2s_key"], keys["c2s_iv"], keys["s2c_key"], keys["s2c_iv"]
    )


def server_channel(keys: dict) -> SecureChannel:
    # El servidor, al reves: envia con s2c y recibe con c2s
    return SecureChannel(
        keys["s2c_key"], keys["s2c_iv"], keys["c2s_key"], keys["c2s_iv"]
    )
