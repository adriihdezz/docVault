import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# NOTAS!
# Las funciones devuelven diccionarios para mayor comodidad de guardado en la DB (formato JSON)
# full_cipher se divide y luego se vuelve a juntar porque las pruebas negativas piden ir contra el tag, no contra todo el mensaje cifrado


def generate_key() -> bytes:
    """Genera una clave aleatoria de 256 bits: la DEK con la que se cifran las recetas."""
    return AESGCM.generate_key(bit_length=256)


def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> dict:
    """Cifra el mensaje con AES-256-GCM"""
    nonce = os.urandom(12)
    aes = AESGCM(key)
    full_cipher = aes.encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ciphertext": full_cipher[:-16], "tag": full_cipher[-16:]}


def encrypt_with_nonce(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes | None = None
) -> dict:
    """Cifra con AES-256-GCM usando el nonce dado. Solo para el canal (nonce = IV xor contador)"""
    if len(nonce) != 12:
        raise ValueError(f"El nonce debe medir 12 bytes, ha recibido {len(nonce)}")
    aes = AESGCM(key)
    full_cipher = aes.encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ciphertext": full_cipher[:-16], "tag": full_cipher[-16:]}


def decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes | None = None
) -> bytes:
    """Descifra el mensaje y ademas lo verifica, lanzando un InvalidTag en caso de erroneo"""
    aes = AESGCM(key)
    return aes.decrypt(nonce, ciphertext + tag, aad)
