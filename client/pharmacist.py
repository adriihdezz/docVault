"""CLI del farmaceutico (§1.2, §2.7).

Hoy va la pieza central: la verificacion local de cada receta que manda el
historial. Los menus y el login con rol llegan con el bloque de
connection.login (dia 10); esta funcion es la que no se fia del servidor.

La verificacion la hace el farmaceutico en SU equipo, con la CA de
client/trust/: aunque el servidor este comprometido, no puede fabricar una
firma de medico que pase aqui. El servidor filtra; el farmaceutico garantiza
(§4.6).
"""

from datetime import datetime, timezone

from common.receta import canonical_json
from crypto_core import asymmetric, certificates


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

    # Y la receta sigue en vigor hoy, aunque el certificado haya caducado
    try:
        caducidad = datetime.fromisoformat(receta["fecha_caducidad"])
    except (KeyError, TypeError, ValueError):
        return False, "la receta no trae una fecha de caducidad valida"

    if datetime.now(timezone.utc) > caducidad:
        return False, "receta caducada"

    return True, ""
