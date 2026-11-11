from cryptography.hazmat.bindings._rust import Encoding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import PublicFormat


def generate_public_private_key() -> tuple[
    ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey
]:
    # Genero la clave privada
    private_key: ec.EllipticCurvePrivateKey = ec.generate_private_key(ec.SECP256R1())

    # Genero la clave publica
    public_key: ec.EllipticCurvePublicKey = private_key.public_key()

    return (private_key, public_key)


def sign(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    # Genero la firma (el hash y el numero randonm se calculan internamente)
    message_sign: bytes = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    return message_sign


def check_sign(
    public_key: ec.EllipticCurvePublicKey, message: bytes, message_sign: bytes
) -> bool:
    try:
        # Verifico la firma usando la clave publica
        public_key.verify(message_sign, message, ec.ECDSA(hashes.SHA256()))
        # Si llego aqui, es que la firma coincide
        return True
    except InvalidSignature:
        # Si llego aqui, es que la firma no coincide
        return False


# ------------ Implemento ECDH -----------------


def calculate_shared_secret(
    private_key: ec.EllipticCurvePrivateKey, public_key: ec.EllipticCurvePublicKey
) -> bytes:
    # Ya conozco la curva y el punto generador G (estan en el objeto EllipticCurvePublicKey)
    secret = private_key.exchange(ec.ECDH(), public_key)
    return secret


# Funcion para pasar por el socket, almacenar y firmar
def public_key_to_bytes(public_key: ec.EllipticCurvePublicKey) -> bytes:
    bytes_public_key = public_key.public_bytes(
        encoding=Encoding.X962, format=PublicFormat.UncompressedPoint
    )
    return bytes_public_key


# Funcion para interpretar a partir de bytes
def public_key_from_bytes(data: bytes) -> ec.EllipticCurvePublicKey:
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    return public_key
