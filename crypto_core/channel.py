import os

from cryptography.hazmat.primitives.asymmetric import ec

from crypto_core import asymmetric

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
