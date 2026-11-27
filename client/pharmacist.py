"""CLI del farmaceutico (§1.2, §2.7): se lanza desde la raiz con python -m client.pharmacist.

El farmaceutico ve el historial de un paciente y verifica cada receta EN SU
PROPIO EQUIPO, con la CA de client/trust/: aunque el servidor este
comprometido, no puede fabricar una firma de medico que pase aqui. El
servidor filtra; el farmaceutico garantiza (§4.6). Muestra OK o ERROR con el
motivo y manda el veredicto al servidor, que lo apunta en el log encadenado.
"""

import base64
import logging
import os
import sys
from datetime import datetime, timezone

from client.connection import Connection, leer_clave_servidor, login
from common.receta import canonical_json
from crypto_core import asymmetric, certificates
from crypto_core.channel import HandshakeError
from server.server import RUTA_DB, Server

# La CA del farmaceutico, copiada a client/trust/ al instalar (§6): con ella
# verifica los certificados de los medicos, sin pasar por el servidor
RUTA_CERT_CA = os.path.join("client", "trust", "ca_cert.pem")

logger = logging.getLogger("docvault.client")


# ==================== Verificacion local (§2.7) ====================


# receta: la que llega en el historial. firma: los bytes de la firma (la CLI
# decodifica el base64 del JSON antes de llamar). ca_cert: el certificado de
# la CA, cargado de client/trust/ al arrancar. Devuelve (ok, motivo): el
# motivo solo tiene valor cuando ok es False; si todo cuadra va vacio
def verificar_receta(
    receta: dict,
    firma: bytes,
    cert_pem: str,
    ca_cert,
    paciente_pedido: str,
) -> tuple[bool, str]:
    """Comprueba una receta sin fiarse del servidor. Devuelve (True, "") si
    es valida, o (False, motivo) para mostrar ERROR con el porque."""

    # Si la receta no es un diccionario no hay nada que verificar
    if not isinstance(receta, dict):
        return False, "la receta no es un diccionario"

    try:
        cert = certificates.certificate_from_pem(cert_pem.encode("utf-8"))
    except ValueError:
        return False, "el certificado no es PEM valido"

    # La fecha de emision decide cuando se mira el certificado: no ahora,
    # sino cuando se emitio la receta (decision 15). Un titulo vigente hoy
    # puede no haberlo estado ayer
    try:
        emision = datetime.fromisoformat(receta["fecha_emision"])
    except (KeyError, TypeError, ValueError):
        return False, "la receta no trae una fecha de emision valida"

    try:
        certificates.verify_certificate(cert, ca_cert, now=emision)
    except certificates.CertificateError as motivo:
        return False, "certificado en la fecha de emision: " + str(motivo)

    # La serie de la receta es la del certificado. OJO con el campo medico:
    # en la receta es el username de la cuenta, y el certificado lleva el
    # nombre real (decision 11), no son comparables en la farmacia. Como la
    # serie es unica (la BD no admite dos certificados con la misma), es la
    # serie lo que ata la receta a este medico
    if str(receta.get("serie_cert")) != str(cert.serial_number):
        return False, "la serie de la receta no coincide con el certificado"

    # El paciente de la receta es el que tengo delante, no otro
    if receta.get("paciente") != paciente_pedido:
        return False, "la receta es de otro paciente"

    # La firma la hizo la clave privada de ESTE certificado, sobre el JSON
    # canonico tal cual llega en la receta
    if not asymmetric.check_sign(
        cert.public_key(), canonical_json(receta), firma
    ):
        return False, "firma no valida"
    logger.debug("firma de la receta verificada: ECDSA P-256 con SHA-256")

    # Y la receta sigue en vigor hoy, aunque el certificado haya caducado
    try:
        caducidad = datetime.fromisoformat(receta["fecha_caducidad"])
    except (KeyError, TypeError, ValueError):
        return False, "la receta no trae una fecha de caducidad valida"

    if datetime.now(timezone.utc) > caducidad:
        return False, "receta caducada"

    return True, ""


# ==================== CLI ====================


# El resultado de verificar llega al log del servidor: quien dispenso,
# que receta y con que veredicto (§2.7)
def enviar_veredicto(conn, server, id_receta: str, resultado: str) -> None:
    respuesta = conn.enviar(server.veredicto, id=id_receta, resultado=resultado)
    if not respuesta["ok"]:
        print(f"No he podido registrar el veredicto: {respuesta['error']}")


# El historial del paciente pedido, receta a receta verificada aqui
def ver_historial(conn, server, ca_cert):
    paciente = input("Usuario del paciente: ").strip()

    # El farmaceutico puede pedir el de cualquier paciente (§1.3); el
    # servidor le anade a cada receta la firma y el certificado del medico
    respuesta = conn.enviar(server.historial, paciente=paciente)
    if not respuesta["ok"]:
        print(f"Error: {respuesta['error']}")
        return

    recetas = respuesta["datos"]["recetas"]
    if not recetas:
        print(f"{paciente} no tiene recetas")
        return

    for item in recetas:
        # Una corrupta no trae contenido: no hay nada que verificar y no
        # se dispensa, pero el veredicto tambien va al log
        if item.get("corrupta"):
            print(f"\n[CORRUPTA] Receta {item['id']}: los datos guardados se han manipulado")
            enviar_veredicto(conn, server, item["id"], "ERROR")
            continue

        r = item["receta"]
        print(f"\nReceta {r['id']}")
        print(f"  Medicamento: {r['medicamento']}  Dosis: {r['dosis']}  Pauta: {r['pauta']}")

        # Sin certificado del medico no hay verificacion posible: el
        # servidor no puede dar fe de una receta que no puede ensenar
        if item.get("cert_pem") is None:
            print("  ERROR: el servidor no tiene el certificado del medico")
            enviar_veredicto(conn, server, item["id"], "ERROR")
            continue

        # La firma viene en base64 del JSON: a bytes antes de verificar
        firma = base64.b64decode(item["firma"])
        ok, motivo = verificar_receta(r, firma, item["cert_pem"], ca_cert, paciente)

        if ok:
            print("  OK: receta verificada")
        else:
            print(f"  ERROR: {motivo}")

        enviar_veredicto(conn, server, item["id"], "OK" if ok else "ERROR")


# Menu con sesion de farmaceutico
def menu(conn, server, ca_cert):
    while True:
        print()
        print("1. Ver historial de un paciente")
        print("2. Cerrar sesion")
        opcion = input("Opcion: ").strip()

        if opcion == "1":
            ver_historial(conn, server, ca_cert)

        # Logout primero: el server borra sesion y canal y nadie hereda mi rol
        elif opcion == "2":
            conn.enviar(server.logout)
            print("Sesion cerrada")
            break

        else:
            print(f"Opcion no valida: {opcion}")


# Arranco el server en mi proceso, leo el ancla de confianza y la CA, y menu sin sesion
def main():
    server = Server.load(RUTA_DB)

    clave_servidor = leer_clave_servidor()
    if clave_servidor is None:
        server.conn.close()
        sys.exit(1)

    # La CA contra la que verificar cada receta: SIEMPRE la mia local, nunca
    # la que pudiera mandar el servidor
    try:
        with open(RUTA_CERT_CA, "rb") as f:
            ca_cert = certificates.certificate_from_pem(f.read())
    except (OSError, ValueError):
        print(f"No encuentro un certificado de CA valido en {RUTA_CERT_CA}")
        print("Copia ca/data/ca_cert.pem a client/trust/ (§6)")
        server.conn.close()
        sys.exit(1)

    while True:
        print()
        print("1. Iniciar sesion")
        print("2. Salir")
        opcion = input("Opcion: ").strip()

        if opcion == "1":
            # Handshake nuevo en cada login: el logout borra el canal
            try:
                conn = Connection(server, clave_servidor)
            except HandshakeError:
                print("El servidor no es quien dice ser: no le mando nada y salgo")
                server.conn.close()
                sys.exit(1)

            # Solo paso al menu si hay sesion y es de farmaceutico
            usuario = login(conn, server, "farmaceutico")
            if usuario is not None:
                menu(conn, server, ca_cert)

        elif opcion == "2":
            break

        else:
            print(f"Opcion no valida: {opcion}")

    server.conn.close()


if __name__ == "__main__":
    main()
