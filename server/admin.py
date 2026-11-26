import argparse
import getpass
import logging
import sys

from common import validation
from crypto_core import certificates, hashing
from server import db
from server.server import RUTA_CERT_CA, RUTA_DB, Server

# Log de depuracion: algoritmos y tamanos, nunca claves ni contrasenas
logger = logging.getLogger("docvault.server")

# ==================== Alta de farmaceutico (§2.3) ====================


# Las mismas validaciones y el mismo hash que registro: la unica diferencia
# es el rol y que lo hace el administrador, no el propio interesado
def alta_farmaceutico(server: Server, username: str, password: str) -> bool:
    if not validation.check_username(username):
        print("Nombre de usuario no valido: de 3 a 32 caracteres, solo minusculas, digitos y '_'")
        return False

    fallos = validation.check_password_policy(password)
    if fallos:
        print("Contrasena no valida: " + ", ".join(fallos))
        return False

    if db.get_user(server.conn, username) is not None:
        print("Ese nombre de usuario ya existe")
        return False

    sal = hashing.generate_salt()
    hash_password = hashing.derive_key_from_password(
        password, sal, **server.argon_params
    )
    db.create_user(server.conn, username, "farmaceutico", sal, hash_password)

    logger.debug("alta de farmaceutico: contrasena hasheada con Argon2id")
    server._log(username, "alta_farmaceutico")
    return True


# ==================== Alta de medico (§2.3) ====================


# El certificado es el titulo del medico: lo firma la CA y admin.py lo
# comprueba contra ella antes de dar de alta a nadie
def alta_medico(
    server: Server,
    username: str,
    password: str,
    cert_pem: bytes,
    ca_cert_path: str,
) -> bool:
    if not validation.check_username(username):
        print("Nombre de usuario no valido: de 3 a 32 caracteres, solo minusculas, digitos y '_'")
        return False

    fallos = validation.check_password_policy(password)
    if fallos:
        print("Contrasena no valida: " + ", ".join(fallos))
        return False

    if db.get_user(server.conn, username) is not None:
        print("Ese nombre de usuario ya existe")
        return False

    # El titulo: primero que sea un certificado de verdad
    try:
        cert = certificates.certificate_from_pem(cert_pem)
    except ValueError:
        print("El fichero no contiene un certificado PEM valido")
        return False

    # Y que sea de nuestra CA y este en vigor (firmante y caducidad)
    try:
        with open(ca_cert_path, "rb") as f:
            ca_cert = certificates.certificate_from_pem(f.read())
        certificates.verify_certificate(cert, ca_cert)
    except OSError:
        print("No se encuentra el certificado de la CA en " + ca_cert_path)
        return False
    except certificates.CertificateError as e:
        print("Certificado no valido: " + str(e))
        return False

    nombre = certificates.get_nombre(cert)
    colegiado = certificates.get_colegiado(cert)
    # El numero de serie es el identificador unico del certificado: dos
    # cuentas no pueden colgar del mismo titulo
    serie = str(cert.serial_number)

    if db.colegiado_exists(server.conn, colegiado):
        print("Ya hay un medico dado de alta con el colegiado " + colegiado)
        return False

    if db.serie_exists(server.conn, serie):
        print("Ese certificado ya esta asociado a otro medico")
        return False

    sal = hashing.generate_salt()
    hash_password = hashing.derive_key_from_password(
        password, sal, **server.argon_params
    )
    medico_id = db.create_user(server.conn, username, "medico", sal, hash_password)

    # El PEM se reserializa del certificado ya verificado: se guarda lo que
    # se comprobo, no los bytes crudos que traia el fichero
    cert_pem_normalizado = certificates.to_pem(cert).decode("utf-8")
    db.add_certificate(server.conn, medico_id, colegiado, serie, cert_pem_normalizado)

    logger.debug(
        "alta de medico: certificado X.509 verificado contra la CA (ECDSA P-256); "
        "contrasena hasheada con Argon2id"
    )
    server._log(username, "alta_medico")
    print("Medico dado de alta: " + nombre + " (colegiado " + colegiado + ")")
    return True


# ==================== CLI ====================


def main():
    parser = argparse.ArgumentParser(
        prog="python -m server.admin",
        description="Altas de medicos y farmaceuticos en el equipo del servidor (§2.3)",
    )
    comandos = parser.add_subparsers(dest="comando", required=True)

    farmaceutico = comandos.add_parser(
        "farmaceutico", help="Dar de alta a un farmaceutico"
    )
    farmaceutico.add_argument("username")

    medico = comandos.add_parser("medico", help="Dar de alta a un medico")
    medico.add_argument("username")
    medico.add_argument("cert_pem", help="Fichero PEM con el certificado del medico")

    args = parser.parse_args()

    # Al arrancar, Server.load pide la contrasena maestra: admin.py necesita
    # la log_key para apuntar las altas en el log encadenado
    admin_server = Server.load(RUTA_DB, ca_cert_path=RUTA_CERT_CA)

    contrasena = getpass.getpass("Contrasena inicial de " + args.username + ": ")

    if args.comando == "farmaceutico":
        if alta_farmaceutico(admin_server, args.username, contrasena):
            print("Farmaceutico " + args.username + " dado de alta")
        else:
            sys.exit(1)
    elif args.comando == "medico":
        try:
            with open(args.cert_pem, "rb") as f:
                cert_pem = f.read()
        except OSError:
            print("No se puede leer el certificado: " + args.cert_pem)
            sys.exit(1)

        if alta_medico(admin_server, args.username, contrasena, cert_pem, RUTA_CERT_CA):
            print("Medico " + args.username + " dado de alta")
        else:
            sys.exit(1)


if __name__ == "__main__":
    main()
