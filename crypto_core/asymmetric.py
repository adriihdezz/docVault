from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_der_private_key,
    load_pem_public_key,
)


def generate_private_public_key() -> tuple[
    ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey
]:
    # La clave privada de la curva P-256 (SECP256R1): la curva de todo el
    # proyecto, con 128 bits de seguridad y firmas cortas
    private_key: ec.EllipticCurvePrivateKey = ec.generate_private_key(ec.SECP256R1())

    # La publica se deriva de la privada: es el mismo par, no dos claves sueltas
    public_key: ec.EllipticCurvePublicKey = private_key.public_key()

    return (private_key, public_key)


def sign(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    # Firma ECDSA: la libreria hashea con SHA-256 y saca un k aleatorio
    # distinto por firma. Por eso firmar dos veces el mismo mensaje da dos
    # firmas distintas... y las dos validas: lo que se verifica es el
    # mensaje, no que la firma sea siempre igual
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


# ============ Se usa en ECDH =====================
def calculate_shared_secret(
    private_key: ec.EllipticCurvePrivateKey, public_key: ec.EllipticCurvePublicKey
) -> bytes:
    # ECDH: mi privada por el punto publico del otro lado. Los dos hacen lo
    # mismo con sus claves cruzadas y llegan al mismo secreto, que nunca
    # viaja: solo viajan las publicas
    secret = private_key.exchange(ec.ECDH(), public_key)
    return secret


# =================================================


# La publica en 65 bytes SEC1 sin comprimir: tamano fijo para las
# concatenaciones del handshake (punto 65 || nonce 32), y tal como viaja
# entre Connection y el servidor
def public_key_to_bytes(public_key: ec.EllipticCurvePublicKey) -> bytes:
    bytes_public_key = public_key.public_bytes(
        encoding=Encoding.X962, format=PublicFormat.UncompressedPoint
    )
    return bytes_public_key


# Funcion para interpretar a partir de bytes
def public_key_from_bytes(data: bytes) -> ec.EllipticCurvePublicKey:
    public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), data)
    return public_key


# Funcion para pasar una clave privada a bytes
def private_key_to_pkcs8(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.private_bytes(
        # DER: formato binario compacto (la privada no se va a leer a ojo)
        encoding=Encoding.DER,
        # PKCS#8: estandar para guardar claves privadas (vale para cualquier tipo de clave)
        format=PrivateFormat.PKCS8,
        # Sin cifrar: el cifrado lo hago yo despues con mi AES-GCM y la KEK
        encryption_algorithm=NoEncryption(),
    )


# Funcion para pasar de bytes (PKCS#8, DER) a clave privada
def private_key_from_pkcs8(data: bytes) -> ec.EllipticCurvePrivateKey:
    # password=None porque los bytes no van cifrados (el cifrado lo hace key_manager)
    private_key = load_der_private_key(data, password=None)

    # La libreria puede devolver cualquier tipo de clave, compruebo que es de curva eliptica
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise TypeError("La clave no es de curva eliptica")

    return private_key


# Funcion para pasar una clave publica a texto PEM (para guardarla en client/trust/)
def public_key_to_pem(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(
        # PEM: formato de texto con cabeceras -----BEGIN PUBLIC KEY-----
        encoding=Encoding.PEM,
        # SubjectPublicKeyInfo: estandar para claves publicas (el que usan los certificados)
        format=PublicFormat.SubjectPublicKeyInfo,
    )


# Funcion para pasar de texto PEM a clave publica
def public_key_from_pem(data: bytes) -> ec.EllipticCurvePublicKey:
    public_key = load_pem_public_key(data)

    # La libreria puede devolver cualquier tipo de clave, compruebo que es de curva eliptica
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise TypeError("La clave no es de curva eliptica")

    return public_key
