# CLI del medico (§1.2, §2.3, §2.5): se lanza desde la raiz con python -m client.doctor

import base64
import getpass
import logging
import os
import sys
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidTag

from client.connection import Connection, leer_clave_servidor, login
from common import receta
from crypto_core import asymmetric, certificates, key_manager
from crypto_core.channel import HandshakeError
from server.server import RUTA_DB, Server

# Ficheros del medico en su equipo, nombres fijos: un medico por equipo (client/data/ no se sube)
CARPETA_DATA = os.path.join("client", "data")
RUTA_KEYSTORE = os.path.join(CARPETA_DATA, "medico_keystore.json")
RUTA_CSR = os.path.join(CARPETA_DATA, "medico.csr")
RUTA_CERT = os.path.join(CARPETA_DATA, "medico_cert.pem")

logger = logging.getLogger("docvault.client")


# Genero en local las claves del medico, su keystore y la CSR para la CA; nada pasa por el server
def alta_medico():
    # Si ya hay keystore no lo piso: perderia la privada y su certificado dejaria de valer
    if os.path.exists(RUTA_KEYSTORE):
        print(f"Ya hay un medico dado de alta en este equipo: {RUTA_KEYSTORE}")
        return

    # Los datos que van en la CSR y luego en el certificado
    nombre = input("Nombre completo: ").strip()
    colegiado = input("Numero de colegiado: ").strip()

    # La frase de paso del keystore no es la contraseña de la cuenta: nunca sale de aqui
    frase = getpass.getpass("Frase de paso del keystore: ")
    repeticion = getpass.getpass("Repite la frase de paso: ")
    if frase != repeticion:
        print("Las frases no coinciden: no se ha hecho el alta")
        return

    os.makedirs(CARPETA_DATA, exist_ok=True)

    # Genero mi par de claves; la privada no sale nunca de este equipo
    privada, _ = asymmetric.generate_private_public_key()

    # Guardo la privada cifrada con la frase; si falla no sigo, una CSR sin su privada no sirve
    if not key_manager.save_keystore(RUTA_KEYSTORE, privada, frase):
        print(f"No he podido guardar el keystore en {RUTA_KEYSTORE}")
        return
    logger.debug("par de claves ECDSA P-256 generado y keystore cifrado con AES-256-GCM, clave derivada con Argon2id")

    # Creo la CSR (ya va firmada con mi privada: prueba de posesion) y la escribo en PEM
    csr = certificates.create_csr(privada, nombre, colegiado)
    logger.debug("CSR creada y firmada con ECDSA P-256 y SHA-256")
    with open(RUTA_CSR, "wb") as f:
        f.write(certificates.to_pem(csr))

    # Le digo al medico el siguiente paso, que es fuera de la CLI
    print(f"Keystore guardado en {RUTA_KEYSTORE}")
    print(f"CSR escrita en {RUTA_CSR}: llevala a la CA para que firme tu certificado")
    print(f"Cuando lo tengas, dejalo en {RUTA_CERT} y pide al administrador el alta de tu cuenta")


# Monto la receta, la firmo en mi equipo con mi privada y la mando con mi certificado
def crear_receta(conn, server, usuario: str):
    # Sin certificado de la CA no puedo firmar recetas que el server acepte
    if not os.path.exists(RUTA_CERT):
        print(f"No encuentro tu certificado en {RUTA_CERT}: haz el alta y llevale la CSR a la CA")
        return

    # Leo mi certificado: de aqui saco la serie y es lo que mando para que verifiquen la firma
    with open(RUTA_CERT, "rb") as f:
        cert_pem = f.read()
    try:
        cert = certificates.certificate_from_pem(cert_pem)
    except ValueError:
        print(f"El fichero {RUTA_CERT} no es un certificado valido")
        return

    # Los campos que pone el medico; id y fecha de emision los pone new_receta
    paciente = input("Usuario del paciente: ").strip()
    medicamento = input("Medicamento: ").strip()
    dosis = input("Dosis: ").strip()
    pauta = input("Pauta: ").strip()
    dias = input("Dias de validez: ").strip()

    # La caducidad la calculo yo en UTC: validate_receta exige zona horaria
    if not dias.isdigit() or int(dias) == 0:
        print("Los dias de validez tienen que ser un numero mayor que 0")
        return
    caducidad = datetime.now(timezone.utc) + timedelta(days=int(dias))

    # medico es mi usuario de la sesion y serie_cert la de mi certificado: el server compara ambos
    nueva = receta.new_receta(
        paciente, usuario, cert.serial_number, medicamento, dosis, pauta, caducidad.isoformat()
    )

    # Abro mi keystore con la frase; si es mala el tag no cuadra y no firmo nada
    frase = getpass.getpass("Frase de paso del keystore: ")
    try:
        privada = key_manager.load_keystore(RUTA_KEYSTORE, frase)
    except InvalidTag:
        print("Frase de paso incorrecta: la receta no se ha firmado")
        return

    # Firmo el JSON canonico: los mismos bytes que verificaran el server y el farmaceutico
    firma = asymmetric.sign(privada, receta.canonical_json(nueva))
    logger.debug("receta firmada: ECDSA P-256 (clave de 256 bits) con SHA-256")

    # Mando receta, firma en base64 (JSON no admite bytes) y certificado en texto
    respuesta = conn.enviar(
        server.guardar_receta,
        receta=nueva,
        firma=base64.b64encode(firma).decode("ascii"),
        cert=cert_pem.decode("utf-8"),
    )

    if respuesta["ok"]:
        print(f"Receta guardada: {nueva['id']}")
    else:
        print(f"Receta rechazada: {respuesta['error']}")


# Pido el historial de un paciente y lo enseño, marcando las recetas corruptas
def ver_historial(conn, server):
    paciente = input("Usuario del paciente: ").strip()

    # El medico puede pedir el de cualquier paciente; el server lo apunta en el log
    respuesta = conn.enviar(server.historial, paciente=paciente)
    if not respuesta["ok"]:
        print(f"Error: {respuesta['error']}")
        return

    recetas = respuesta["datos"]["recetas"]
    if not recetas:
        print(f"{paciente} no tiene recetas")
        return

    for item in recetas:
        # Una corrupta no trae contenido: el tag fallo en el server y no se devuelve basura
        if item.get("corrupta"):
            print(f"\n[CORRUPTA] Receta {item['id']}: los datos guardados se han manipulado")
            continue

        r = item["receta"]
        print(f"\nReceta {r['id']}")
        print(f"  Medicamento: {r['medicamento']}  Dosis: {r['dosis']}  Pauta: {r['pauta']}")
        print(f"  Medico: {r['medico']}  Emitida: {r['fecha_emision']}")
        print(f"  Caduca: {r['fecha_caducidad']}")


# Menu con sesion de medico; solo salgo al cerrar sesion, y siempre despues del logout
def menu(conn, server, usuario: str):
    while True:
        print()
        print("1. Crear receta")
        print("2. Ver historial de un paciente")
        print("3. Cerrar sesion")
        opcion = input("Opcion: ").strip()

        # Los fallos normales (receta rechazada, frase mal) los gestiona cada funcion y sigo aqui
        if opcion == "1":
            crear_receta(conn, server, usuario)

        elif opcion == "2":
            ver_historial(conn, server)

        # Logout primero: el server borra sesion y canal y nadie hereda mi rol
        elif opcion == "3":
            conn.enviar(server.logout)
            print("Sesion cerrada")
            break

        else:
            print(f"Opcion no valida: {opcion}")


# Arranco el server en mi proceso, leo el ancla de confianza y muestro el menu sin sesion
def main():
    # Cargo el server: load pide la contraseña maestra y sale solo si algo falla
    server = Server.load(RUTA_DB)

    # Leo la publica del server de client/trust/; sin ella no puedo verificarle
    clave_servidor = leer_clave_servidor()
    if clave_servidor is None:
        server.conn.close()
        sys.exit(1)

    while True:
        print()
        print("1. Alta de medico")
        print("2. Iniciar sesion")
        print("3. Salir")
        opcion = input("Opcion: ").strip()

        # El alta es local: ni server ni canal, el medico aun no tiene cuenta
        if opcion == "1":
            alta_medico()

        elif opcion == "2":
            # Handshake nuevo en cada login: el logout borra el canal y asi no arrastro uno roto
            try:
                conn = Connection(server, clave_servidor)
            except HandshakeError:
                print("El servidor no es quien dice ser: no le mando nada y salgo")
                server.conn.close()
                sys.exit(1)

            # Solo paso al menu si hay sesion y es de medico; me quedo el usuario para las recetas
            usuario = login(conn, server, "medico")
            if usuario is not None:
                menu(conn, server, usuario)

        elif opcion == "3":
            break

        # Cualquier otra cosa: aviso y vuelvo a enseñar el menu
        else:
            print(f"Opcion no valida: {opcion}")

    # Una sola salida normal: cierro la BD del server aqui
    server.conn.close()


if __name__ == "__main__":
    main()
