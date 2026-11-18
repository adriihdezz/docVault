import hashlib
import hmac
import os

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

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


# HMAC "anterior" de la primera entrada de una cadena (§4.4): 32 bytes a cero.
# Es publico y constante: la seguridad esta en la clave, no en este valor,
# y tiene que ser fijo para que la cadena se pueda re-verificar en cualquier momento
GENESIS_HMAC = b"\x00" * 32


def chain_hmac(key: bytes, entry: bytes, previous_hmac: bytes) -> bytes:
    """HMAC encadenado de una entrada del log (§4.4):
    hmac_i = HMAC(K, entrada_i || hmac_{i-1})

    La entrada es id || fecha || usuario || evento; quien llama decide como
    juntar los campos. Al incluir el hmac anterior, un cambio en una entrada
    rompe tambien todos los hmac posteriores (detecta borrados e inserciones
    en medio, no solo modificaciones).
    """
    return hmac_sha256(key, entry + previous_hmac)


def verify_chain(key: bytes, entries: list[tuple[bytes, bytes]]) -> int | None:
    """Recorre pares (entrada, hmac) en orden y recalcula la cadena completa.

    Devuelve el indice de la primera entrada rota, o None si toda la cadena
    es correcta. Lo que viene despues de una entrada rota tambien esta roto,
    asi que basta con devolver la primera.
    """
    previous_hmac = GENESIS_HMAC
    for indice, (entry, stored_tag) in enumerate(entries):
        expected_tag = chain_hmac(key, entry, previous_hmac)
        if not hmac.compare_digest(expected_tag, stored_tag):
            return indice
        previous_hmac = stored_tag
    return None


# La llamare x veces, donde x es el numero de claves que derivo de la password maestra
def hkdf_derive(
    secret: bytes, salt: bytes | None, info: bytes, length: int = 32
) -> bytes:
    # Cada instancia de HKDF es de un solo uso, por eso se crea una nueva cada vez
    kdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)

    # El secreto se pasa a derive(), no al constructor
    return kdf.derive(secret)
