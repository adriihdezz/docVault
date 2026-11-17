import hashlib
import hmac
import os

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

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


def generate_salt() -> bytes:
    # Genero 16 bytes aleatorios con el generador del sistema operativo
    # Cada usuario tiene su sal, asi dos usuarios con la misma password tienen hashes distintos
    return os.urandom(16)


# Parametros de Argon2id propuestos : 3 iteraciones, 4 carriles y 64 MiB de memoria (en KiB)
ARGON2_DEFAULTS = {"length": 32, "iterations": 3, "lanes": 4, "memory_cost": 64 * 1024}


def _make_kdf(salt: bytes, params_argon) -> Argon2id:
    # Cada instancia es de un solo uso, por eso se crea una nueva cada vez
    # Mezclo los valores por defecto con los que me pasen, los que me pasen ganan
    params = {**ARGON2_DEFAULTS, **params_argon}
    return Argon2id(salt=salt, **params)


def derive_key_from_password(password: str, salt: bytes, **params_argon) -> bytes:
    # Paso la password a bytes, porque Argon2id solo trabaja con bytes
    # Retorno el hash de 32 bytes que sale de mezclar la password con la sal
    return _make_kdf(salt, params_argon).derive(password.encode("utf-8"))


def verify_password(
    password: str, salt: bytes, expected_hash: bytes, **params_argon
) -> bool:
    # Recalculo el hash con la password y la sal, y lo comparo con el que tengo guardado
    # Tengo que usar los mismos parametros con los que se creo el hash, si no nunca coinciden
    try:
        _make_kdf(salt, params_argon).verify(password.encode("utf-8"), expected_hash)
        # Si llego aqui, es que los hashes son identicos
        return True
    except InvalidKey:
        # Si llego aqui no coinciden los hashes
        return False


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
