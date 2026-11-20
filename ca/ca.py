import argparse
import getpass
import os
import sys

from cryptography.exceptions import InvalidTag

from crypto_core import certificates
from crypto_core.asymmetric import generate_private_public_key
from crypto_core.key_manager import load_keystore, save_keystore

# ==================== Rutas y constantes ====================

# Todo se lanza desde la raiz con python -m (§9): rutas relativas a la raiz.
# ca/data/ esta en .gitignore: el keystore de la CA JAMAS se sube al repositorio
CARPETA_DATA = os.path.join("ca", "data")
RUTA_KEYSTORE = os.path.join(CARPETA_DATA, "ca_keystore.json")
RUTA_CERT_CA = os.path.join(CARPETA_DATA, "ca_cert.pem")

MENSAJE_TRUST = (
    "Copia ca/data/ca_cert.pem en client/trust/ y en server/trust/: "
    "es el ancla de confianza de todo el sistema"
)


# ==================== init: crear la CA (una sola vez) ====================


# Crea el par de claves de la CA, guarda la privada en su keystore con frase
# de paso y escribe su certificado autofirmado. Devuelve False si ya habia
# una CA: regenerarla de encima invalidaria todos los medicos ya emitidos,
# asi que eso se hace a mano y a conciencia
def init_ca(
    keystore_path: str, cert_path: str, passphrase: str, **argon_params
) -> bool:
    if os.path.exists(keystore_path):
        print("Ya existe una CA en " + keystore_path)
        print("Si de verdad quieres regenerarla, borra el fichero a mano")
        return False

    # Las carpetas de datos pueden no existir en una instalacion limpia
    os.makedirs(os.path.dirname(keystore_path), exist_ok=True)
    os.makedirs(os.path.dirname(cert_path), exist_ok=True)

    # El par de claves de la CA. La privada jamas sale de este equipo
    ca_private_key, _ = generate_private_public_key()

    # La privada se guarda cifrada con la frase de paso (sal + Argon2id + AES-GCM)
    if not save_keystore(keystore_path, ca_private_key, passphrase, **argon_params):
        print("No se ha podido escribir el keystore en " + keystore_path)
        return False

    # El certificado autofirmado es publico: sin cifrar y para repartirlo
    ca_cert = certificates.create_ca_certificate(ca_private_key)
    with open(cert_path, "wb") as f:
        f.write(certificates.to_pem(ca_cert))

    return True


# ==================== emitir: el trabajo del dia a dia ====================


# Emite el certificado de un medico a partir de su CSR. Los pasos automaticos
# van primero (cargar la CA y verificar la CSR); el paso humano entra por
# confirmar: una funcion que ensena nombre y colegiado y devuelve True o False.
# Devuelve (True, "") si se emite, o (False, motivo) si no
def emitir_certificado(
    csr_path: str,
    salida_pem: str,
    keystore_path: str,
    ca_cert_path: str,
    passphrase: str,
    confirmar=None,
    **argon_params,
) -> tuple[bool, str]:
    # 1. La CSR del fichero que el medico trae en persona
    try:
        with open(csr_path, "rb") as f:
            csr = certificates.csr_from_pem(f.read())
    except FileNotFoundError:
        return False, "no existe el fichero de la CSR: " + csr_path
    except (OSError, ValueError):
        return False, "el fichero no contiene una CSR valida (PEM): " + csr_path

    # 2. La clave privada de la CA solo existe en este equipo: frase de paso
    try:
        ca_private_key = load_keystore(keystore_path, passphrase, **argon_params)
    except InvalidTag:
        return False, "frase de paso de la CA incorrecta"
    except OSError:
        return False, "no se encuentra el keystore de la CA en " + keystore_path

    # 3. Lo automatico: la firma de la CSR tiene que verificar. Si alguien la
    # altero (por ejemplo el colegiado), aqui se acaba
    if not certificates.verify_csr(csr):
        return False, "la firma de la CSR no verifica: esta alterada, no se emite"

    # 4. El paso humano: el operador compara con el DNI y decide
    if confirmar is not None and not confirmar(csr):
        return False, "cancelado por el operador: no coincide con los documentos"

    # 5. El certificado de la CA (publico) para firmar como emisor
    try:
        with open(ca_cert_path, "rb") as f:
            ca_cert = certificates.certificate_from_pem(f.read())
    except (OSError, ValueError):
        return False, "no se ha podido leer el certificado de la CA en " + ca_cert_path

    # 6. Emitir (2 anos por defecto) y escribir el certificado del medico
    cert = certificates.issue_certificate(csr, ca_cert, ca_private_key)
    with open(salida_pem, "wb") as f:
        f.write(certificates.to_pem(cert))

    return True, ""


# ==================== CLI ====================


# El software no puede verificar identidades: enseña los datos de la CSR y
# es el operador quien compara con el DNI y el carnet de colegiado
def _confirmar_con_dni(csr) -> bool:
    print("\nSolicitante:")
    print("  Nombre:     " + certificates.get_nombre(csr))
    print("  Colegiado:  " + certificates.get_colegiado(csr))
    respuesta = input("Coinciden con los documentos presentados? (si/no): ")
    return respuesta.strip().lower() in ("si", "s", "y", "yes")


def main():
    parser = argparse.ArgumentParser(
        prog="python -m ca.ca",
        description="Autoridad certificadora de DocVault (equipo aparte del servidor)",
    )
    comandos = parser.add_subparsers(dest="comando", required=True)

    comandos.add_parser("init", help="Crea las claves y el certificado de la CA")
    emitir_parser = comandos.add_parser(
        "emitir", help="Emite el certificado de un medico a partir de su CSR"
    )
    emitir_parser.add_argument("csr_pem", help="Fichero .pem con la CSR del medico")
    emitir_parser.add_argument(
        "salida_pem", help="Fichero .pem donde escribir el certificado"
    )

    args = parser.parse_args()

    if args.comando == "init":
        frase = getpass.getpass("Frase de paso de la CA: ")
        repeticion = getpass.getpass("Repite la frase de paso: ")
        if frase != repeticion:
            print("Las frases de paso no coinciden: la CA no se ha creado")
            sys.exit(1)

        if init_ca(RUTA_KEYSTORE, RUTA_CERT_CA, frase):
            print("CA creada: keystore en " + RUTA_KEYSTORE)
            print("Certificado en " + RUTA_CERT_CA)
            print(MENSAJE_TRUST)
        else:
            sys.exit(1)

    elif args.comando == "emitir":
        frase = getpass.getpass("Frase de paso de la CA: ")
        ok, motivo = emitir_certificado(
            args.csr_pem,
            args.salida_pem,
            RUTA_KEYSTORE,
            RUTA_CERT_CA,
            frase,
            confirmar=_confirmar_con_dni,
        )
        if ok:
            print("Certificado emitido en " + args.salida_pem)
        else:
            print("ERROR: " + motivo)
            sys.exit(1)


if __name__ == "__main__":
    main()
