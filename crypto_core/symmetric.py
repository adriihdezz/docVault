import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# NOTAS!
# Las funciones devuelven diccionarios para mayor comodidad de guardado en la DB (formato JSON)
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
