import hashlib
import hmac

from cryptography.hazmat.primitives import hashes

# Tamano del bloque interno de SHA-256, en bytes (RFC 2104)
BLOCK_SIZE = 64


def calculate_hash(message: bytes) -> bytes:
    # Genero el contexto para calcular el hash con SHA256
    context = hashes.Hash(hashes.SHA256())

    # Meto el mensaje en la funcion hash
    context.update(message)

    # Obtengo el hash del mensaje
    message_hash = context.finalize()

    return message_hash


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    """HMAC-SHA256 implementado a mano segun el RFC 2104:
    H((K XOR opad) || H((K XOR ipad) || m))
    """
    # Si la clave es mas larga que el bloque, se resume primero
    if len(key) > BLOCK_SIZE:
        key = hashlib.sha256(key).digest()

    # Se rellena la clave con ceros hasta el tamano del bloque
    key = key.ljust(BLOCK_SIZE, b"\x00")

    # ipad = 0x36 y opad = 0x5c
    inner_pad = bytes(byte ^ 0x36 for byte in key)
    outer_pad = bytes(byte ^ 0x5C for byte in key)

    # Hash interior con ipad y el mensaje, hash exterior con opad
    inner_hash = hashlib.sha256(inner_pad + message).digest()
    return hashlib.sha256(outer_pad + inner_hash).digest()


def verify_hmac(key: bytes, message: bytes, tag: bytes) -> bool:
    # compare_digest compara en tiempo constante, sin filtrar por el tiempo
    expected_tag = hmac_sha256(key, message)
    return hmac.compare_digest(expected_tag, tag)
