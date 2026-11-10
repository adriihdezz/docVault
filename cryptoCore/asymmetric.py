from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature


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
