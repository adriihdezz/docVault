"""Formato de los mensajes dentro del canal seguro (seccion 4.5).

Cliente y servidor se pasan diccionarios convertidos a JSON en UTF-8. No hay
campo "tipo": cada accion es un metodo distinto del servidor (seccion 6).
Las respuestas del servidor tienen siempre la forma {"ok", "datos", "error"}.
"""

import json


def encode(datos: dict) -> bytes:
    """Diccionario -> bytes JSON en UTF-8, listos para cifrar con el canal"""
    if not isinstance(datos, dict):
        raise ValueError("el mensaje debe ser un diccionario")
    # dict -> texto JSON (str) -> bytes UTF-8
    # Si hay bytes dentro (una firma sin base64), json.dumps lanza TypeError
    texto = json.dumps(datos, ensure_ascii=False)
    return texto.encode("utf-8")


def decode(data: bytes) -> dict:
    """Bytes recien descifrados -> diccionario"""
    # bytes -> texto
    texto = data.decode("utf-8")
    # texto -> objeto
    datos = json.loads(texto)
    if not isinstance(datos, dict):
        raise ValueError("el mensaje no es un objeto JSON")
    return datos


def make_response(
    valor_ok: bool, valor_datos: dict | None = None, valor_error: str | None = None
) -> bytes:
    """Respuesta del servidor {"ok", "datos", "error"}, ya codificada."""
    # Las tres claves siempre, aunque valgan None: el cliente sabe que forma esperar
    respuesta = {
        "ok": valor_ok,  # True si la accion ha ido bien, False si no
        "datos": valor_datos,  # lo que devuelve la accion (por ejemplo el rol); None si falla
        "error": valor_error,  # texto del error para el usuario; None si ha ido bien
    }
    return encode(respuesta)
