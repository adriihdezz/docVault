import argparse
import getpass
import os
import sys

from cryptography.exceptions import InvalidTag

from crypto_core import asymmetric, certificates, hashing, key_manager, symmetric
from server import db

# ==================== Rutas y constantes ====================

# Todo se lanza desde la raiz con python -m (§9). server/data/ y server/trust/
# estan en .gitignore: ni la base de datos ni nada de claves se sube al repo
CARPETA_DATA = os.path.join("server", "data")
RUTA_DB = os.path.join(CARPETA_DATA, "docvault.db")
RUTA_CLAVE_PUBLICA = os.path.join(CARPETA_DATA, "server_public.pem")
RUTA_CERT_CA = os.path.join("server", "trust", "ca_cert.pem")

MENSAJE_TRUST = (
    "Copia server/data/server_public.pem en client/trust/: la leen todas las "
    "CLIs para verificar al servidor en el handshake"
)


# ==================== init: instalar el servidor (una sola vez) ====================


# Crea la base de datos con las tres filas de claves_servidor (§5): la sal de
# la contraseña maestra (fila "maestra"), la DEK envuelta (fila "dek") y la
# clave privada de firma cifrada (fila "firma_servidor"). Y exporta la clave
# publica para client/trust/. Devuelve False si ya habia un servidor: no se
# pisa nunca sin querer
def init_server(
    db_path: str, export_path: str, master_password: str, **argon_params
) -> bool:
    conn = db.connect(db_path)
    db.create_schema(conn)

    if db.get_server_key(conn, "maestra") is not None:
        print("Ya hay un servidor inicializado en " + db_path)
        print("Si de verdad quieres regenerarlo, borra la base de datos a mano")
        conn.close()
        return False

    # La sal de la contraseña maestra: se guarda tal cual, no es secreta.
    # Sin la contraseña no sirve de nada tenerla
    sal = hashing.generate_salt()

    # El secreto maestro y las tres claves que salen de el con HKDF
    secreto = key_manager.derive_master_secret(master_password, sal, **argon_params)
    claves = key_manager.derive_server_keys(secreto)

    # La DEK es aleatoria y NUNCA se guarda en claro: envuelta con storage_kek.
    # Cambiar la contraseña maestra solo obliga a reenvolverla, las recetas no
    # se tocan (envelope encryption, §4.2)
    dek = symmetric.generate_key()
    dek_envuelta = key_manager.wrap_dek(dek, claves["storage_kek"])

    # El par de firma del handshake: la privada cifrada con la clave "keystore"
    signing_key, signing_public = asymmetric.generate_private_public_key()
    firma_cifrada = key_manager.protect_private_key(signing_key, claves["keystore"])

    # Las tres filas de claves_servidor (§5)
    db.save_server_key(conn, "maestra", sal, b"", b"")
    db.save_server_key(
        conn, "dek", b"", dek_envuelta["nonce"], dek_envuelta["cifrado"]
    )
    db.save_server_key(
        conn,
        "firma_servidor",
        b"",
        firma_cifrada["nonce"],
        firma_cifrada["cifrado"],
    )

    # La clave publica del servidor, para copiarla a client/trust/ (§2.1)
    os.makedirs(os.path.dirname(export_path), exist_ok=True)
    with open(export_path, "wb") as f:
        f.write(asymmetric.public_key_to_pem(signing_public))

    conn.close()
    return True


# ==================== Server: el servidor cargado en cada CLI ====================


class Server:
    """El servidor de DocVault cargado en el proceso de cada CLI (§6).

    Tras load(), en memoria estan la DEK, la clave de firma y la clave HMAC
    del log. En disco no hay nada utilizable sin la contraseña maestra:
    la comprobacion de la contraseña es desarrollar la DEK y ver si el tag
    cuadra (§4.7), sin guardar ningun hash de ella.
    """

    def __init__(self, conn, dek, signing_key, log_key, ca_cert):
        self.conn = conn
        self.dek = dek
        self.signing_key = signing_key
        self.log_key = log_key
        self.ca_cert = ca_cert

    # password=None se pide por teclado: el parametro existe para que los
    # tests se la pasen sin necesidad de getpass
    @classmethod
    def load(
        cls,
        db_path: str,
        password: str | None = None,
        ca_cert_path: str | None = None,
        **argon_params,
    ) -> "Server":
        if password is None:
            password = getpass.getpass("Contraseña maestra: ")
        if ca_cert_path is None:
            ca_cert_path = RUTA_CERT_CA

        conn = db.connect(db_path)
        # Asegura que las tablas existen: sobre un servidor ya montado es un
        # no-op (IF NOT EXISTS), y sobre una base de datos vacia evita el
        # sqlite3.OperationalError del SELECT contra una tabla que no existe
        db.create_schema(conn)

        # Las tres filas que dejo init
        maestra = db.get_server_key(conn, "maestra")
        fila_dek = db.get_server_key(conn, "dek")
        fila_firma = db.get_server_key(conn, "firma_servidor")

        if maestra is None or fila_dek is None or fila_firma is None:
            print("No hay ningun servidor inicializado en " + db_path)
            print("Ejecuta primero: python -m server.server init")
            conn.close()
            sys.exit(1)

        # Las mismas derivaciones que hizo init, con la sal guardada
        secreto = key_manager.derive_master_secret(
            password, maestra["sal"], **argon_params
        )
        claves = key_manager.derive_server_keys(secreto)

        # La comprobacion de la contraseña maestra: si no es la buena, la KEK
        # sale distinta y el tag de la DEK envuelta no cuadra (InvalidTag).
        # No hay ningun hash de la contraseña en ningun sitio
        try:
            dek = key_manager.unwrap_dek(fila_dek, claves["storage_kek"])
            signing_key = key_manager.unprotect_private_key(
                fila_firma, claves["keystore"]
            )
        except InvalidTag:
            print("Contraseña maestra incorrecta: el servidor no puede arrancar")
            conn.close()
            sys.exit(1)

        # El certificado de la CA de server/trust/: con el se verificaran los
        # certificados de los medicos (admin.py y guardar_receta, §2.3 y §2.5)
        try:
            with open(ca_cert_path, "rb") as f:
                ca_cert = certificates.certificate_from_pem(f.read())
        except OSError:
            print("No se encuentra el certificado de la CA en " + ca_cert_path)
            print("Copia ca/data/ca_cert.pem a server/trust/ (§6)")
            conn.close()
            sys.exit(1)

        return cls(conn, dek, signing_key, claves["log_hmac"], ca_cert)


# ==================== CLI ====================


def main():
    parser = argparse.ArgumentParser(
        prog="python -m server.server",
        description="Servidor de DocVault. Las CLIs lo cargan en su proceso (§6)",
    )
    comandos = parser.add_subparsers(dest="comando", required=True)

    comandos.add_parser(
        "init", help="Instala el servidor: contrasena maestra, DEK y claves de firma"
    )

    args = parser.parse_args()

    if args.comando == "init":
        contrasena = getpass.getpass("Contraseña maestra: ")
        repeticion = getpass.getpass("Repite la contraseña maestra: ")
        if contrasena != repeticion:
            print("Las contraseñas no coinciden: el servidor no se ha instalado")
            sys.exit(1)

        if init_server(RUTA_DB, RUTA_CLAVE_PUBLICA, contrasena):
            print("Servidor instalado: base de datos en " + RUTA_DB)
            print("Clave publica exportada a " + RUTA_CLAVE_PUBLICA)
            print(MENSAJE_TRUST)
        else:
            sys.exit(1)


if __name__ == "__main__":
    main()
