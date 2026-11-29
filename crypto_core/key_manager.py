import base64
import json
import os

from cryptography.hazmat.primitives.asymmetric import ec

from crypto_core import asymmetric, hashing, symmetric

# ==================== clave privada (objeto) -> bytes -> clave privada cifrada -> JSON -> fichero ====================


# Pasa la privada a bytes (PKCS#8) y la cifra con la KEK
# Devuelve {"nonce": bytes, "cifrado": bytes}, con cifrado = ciphertext + tag
def protect_private_key(private_key: ec.EllipticCurvePrivateKey, kek: bytes) -> dict:
    # Paso la clave privada a bytes
    bytes_clave_privada = asymmetric.private_key_to_pkcs8(private_key)

    # Cifro con la KEK
    contenido_cifrado = symmetric.encrypt(kek, bytes_clave_privada)

    # Pego el tag al final del ciphertext, asi se guarda en un solo campo (plan, seccion 5)
    return {
        "nonce": contenido_cifrado["nonce"],
        "cifrado": contenido_cifrado["ciphertext"] + contenido_cifrado["tag"],
    }


# Genera la sal, deriva la KEK de la password , protege la clave, escribe el JSON y hace chmod 600
# Devuelve True si se ha guardado, False si ha fallado al escribir el fichero
def save_keystore(
    path: str,
    private_key: ec.EllipticCurvePrivateKey,
    password: str,
    **argon_params,
) -> bool:
    # Genero la sal
    sal = hashing.generate_salt()

    # Genero la kek con la que cifro la clave privada
    # Los ** desempaquetan el diccionario en parametros con nombre (iterations=..., etc.)
    kek = hashing.derive_key_from_password(password, sal, **argon_params)

    # Cifro la clave privada
    contenido_cifrado = protect_private_key(private_key, kek)

    # Preparo el json: JSON no admite bytes, asi que paso todo a base64 (texto)
    datos = {
        "sal": base64.b64encode(sal).decode("ascii"),
        "nonce": base64.b64encode(contenido_cifrado["nonce"]).decode("ascii"),
        "cifrado": base64.b64encode(contenido_cifrado["cifrado"]).decode("ascii"),
    }

    # Escribo el json
    try:
        # Lo creo ya con permisos 600 para que nunca exista con permisos abiertos
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(datos, f)

        # Si el fichero ya existia, os.open no cambia sus permisos, asi que los fuerzo
        os.chmod(path, 0o600)
        return True
    except OSError:
        return False


# ====================  fichero -> JSON -> clave privada cifrada -> bytes -> clave privada (objeto) ====================


# Lee el JSON, deriva la KEK con la sal guardada y descifra la clave privada
def load_keystore(
    path: str, password: str, **argon_params
) -> ec.EllipticCurvePrivateKey:
    # Leo el json del fichero (me devuelve un diccionario con textos en base64)
    with open(path, "r") as f:
        datos = json.load(f)

    # Paso de base64 (texto) a bytes, que es lo que necesitan Argon2id y AES-GCM
    sal = base64.b64decode(datos["sal"])
    nonce = base64.b64decode(datos["nonce"])
    cifrado = base64.b64decode(datos["cifrado"])

    # Derivo la KEK
    kek = hashing.derive_key_from_password(password, sal, **argon_params)

    # Descifro y recupero la clave privada (InvalidTag si la password es incorrecta)
    return unprotect_private_key({"nonce": nonce, "cifrado": cifrado}, kek)


# Descifra con la KEK (InvalidTag si esta mal) y devuelve la clave privada
def unprotect_private_key(blob: dict, kek: bytes) -> ec.EllipticCurvePrivateKey:
    # Separo el tag: son los ultimos 16 bytes de "cifrado"
    ciphertext = blob["cifrado"][:-16]
    tag = blob["cifrado"][-16:]

    # Descifro con la KEK. Si la KEK es incorrecta o esta tocado, salta InvalidTag
    bytes_clave_privada = symmetric.decrypt(kek, blob["nonce"], ciphertext, tag)

    # Paso los bytes a objeto clave
    return asymmetric.private_key_from_pkcs8(bytes_clave_privada)


# ==================== secreto maestro del servidor -> claves derivadas -> DEK envuelta ====================


def derive_master_secret(master_password: str, salt: bytes, **argon_params) -> bytes:
    # Entre la password y las claves hay un secreto intermedio: HKDF quiere
    # un secreto uniforme, y asi la password maestra nunca se usa tal cual
    # en ningun sitio (una password corta y una clave de 32 bytes no son lo
    # mismo para un KDF)
    secreto = hashing.derive_key_from_password(master_password, salt, **argon_params)
    return secreto


def derive_server_keys(master_secret: bytes) -> dict:
    # A partir del secreto, llamo 3 veces distintas a hkdf para generar keys distintas
    kek = hashing.hkdf_derive(master_secret, None, b"storage-kek")
    hmac_key = hashing.hkdf_derive(master_secret, None, b"log-hmac")
    keystore_key = hashing.hkdf_derive(master_secret, None, b"keystore")
    return {"storage_kek": kek, "log_hmac": hmac_key, "keystore": keystore_key}


def wrap_dek(dek: bytes, kek: bytes) -> dict:
    # Una vez tengo la KEK, envuelvo la DEK con AES-GCM
    wrap = symmetric.encrypt(kek, dek)

    # Pego el tag al final del ciphertext, asi se guarda en un solo campo
    return {
        "nonce": wrap["nonce"],
        "cifrado": wrap["ciphertext"] + wrap["tag"],
    }


# Si la KEK es incorrecta (password maestra mala) o la DEK envuelta esta tocada, salta InvalidTag
def unwrap_dek(wrapped: dict, kek: bytes) -> bytes:
    # Separo el tag: son los ultimos 16 bytes de "cifrado"
    ciphertext = wrapped["cifrado"][:-16]
    tag = wrapped["cifrado"][-16:]

    # Descifro con la KEK y devuelvo la DEK
    return symmetric.decrypt(kek, wrapped["nonce"], ciphertext, tag)
