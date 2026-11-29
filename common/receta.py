"""Receta: campos, creacion, validacion y JSON canonico.

La receta es un diccionario normal y viaja siempre como JSON, y asi lo que
se firma, lo que viaja y lo que se guarda es lo mismo, sin conversiones.
La firma NO es un campo de la receta: va al lado, {receta, firma}
"""

import datetime
import json
import uuid

# Los 9 campos de la receta:
# paciente, medico, serie_cert, medicamento, dosis, pauta, fecha_emision, fecha_caducidad, id
CAMPOS = (
    "paciente",
    "medico",
    "serie_cert",
    "medicamento",
    "dosis",
    "pauta",
    "fecha_emision",
    "fecha_caducidad",
    "id",
)


def new_receta(
    paciente: str,
    medico: str,
    serie_cert: int,
    medicamento: str,
    dosis: str,
    pauta: str,
    fecha_caducidad: str,
) -> dict:
    """Crea la receta en el cliente del medico, lista para validar y firmar."""
    # Los 7 campos que llegan + los 2 que pone esta funcion
    receta = {
        "paciente": paciente,
        "medico": medico,
        "serie_cert": serie_cert,
        "medicamento": medicamento,
        "dosis": dosis,
        "pauta": pauta,
        "fecha_caducidad": fecha_caducidad,
        "id": str(uuid.uuid4()),
        "fecha_emision": datetime.datetime.now(datetime.UTC).isoformat(),
    }
    return receta


def validate_receta(receta: dict) -> None:
    """Comprueba la forma de la receta; si algo esta mal, ValueError."""
    # Es un diccionario
    if not isinstance(receta, dict):
        raise ValueError("la receta debe ser un diccionario")

    # Estan los 9 campos de CAMPOS y no hay ninguno de mas
    if set(receta) != set(CAMPOS):
        raise ValueError("la receta no tiene los campos correctos")

    # Las dos fechas se pueden leer como ISO y llevan zona horaria
    if not isinstance(receta["fecha_emision"], str):
        raise ValueError("fecha de emision no valida")
    if not isinstance(receta["fecha_caducidad"], str):
        raise ValueError("fecha de caducidad no valida")
    emision = datetime.datetime.fromisoformat(receta["fecha_emision"])
    caducidad = datetime.datetime.fromisoformat(receta["fecha_caducidad"])
    # Sin zona no se puede comparar con otra con zona, y verify_certificate la rechaza
    if emision.tzinfo is None or caducidad.tzinfo is None:
        raise ValueError("las fechas deben llevar zona horaria")

    # La caducidad es posterior a la emision
    if caducidad <= emision:
        raise ValueError("la caducidad debe ser posterior a la emision")

    # Si todo va bien no devuelve nada


def canonical_json(receta: dict) -> bytes:
    """Receta -> bytes canonicos: los que firma el medico y verifican servidor y farmaceutico."""
    # Formato:
    # - sort_keys: las claves siempre en el mismo orden
    # - separators: sin espacios
    # - ensure_ascii=False + UTF-8: los acentos siempre igual
    # Un solo byte distinto y la firma deja de cuadrar
    texto = json.dumps(
        receta, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return texto.encode("utf-8")
