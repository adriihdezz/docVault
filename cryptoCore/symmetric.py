import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.exceptions import InvalidSignature

# NOTAS!
# Las funciones devuelven diccionarios para mayor comocidad de guardado en la DB (formato JSON)
# fullCipher se divide y luego se vuelve a juntar porque las pruebas negativas piden ir contra el tag, no contra todo el mensaje cifrado


def generarClave() -> bytes:
    """Genera la clave"""
    return AESGCM.generate_key(bit_length=256)


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> dict:
    """Cifra el mensaje con AES-256-GCM"""
    nonce = os.urandom(12)
    aes = AESGCM(key)
    fullCipher = aes.encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ciphertext": fullCipher[:-16], "tag": fullCipher[-16:]}


def decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes | None = None
) -> bytes:
    """Descifra el mensaje y ademas lo verifica, lanzando un InvalidTag en caso de erroneo"""
    aes = AESGCM(key)
    return aes.decrypt(nonce, ciphertext + tag, aad)


def generate_public_private_key() -> tuple[
    ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey
]:
    # Genero la clave privada
    private_key: ec.EllipticCurvePrivateKey = ec.generate_private_key(ec.SECP256R1())

    # Genero la clave publica
    public_key: ec.EllipticCurvePublicKey = private_key.public_key()

    return (private_key, public_key)


def calculate_hash(message_str: str) -> bytes:
    # Paso el mensaje a bytes
    message = message_str.encode()

    # Genero el contexto para calcular el hash con SHA256
    context = hashes.Hash(hashes.SHA256())

    # Meto el mensaje el la funcion hash
    context.update(message)

    # Obtengo el resultado
    message_hash = context.finalize()

    return message_hash


def sign(message: str):

    pass


def check_sign():
    pass


if __name__ == "__main__":
    pass
