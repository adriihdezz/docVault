"""Validacion de entradas compartida por cliente y servidor (§2.2).

El cliente la usa para avisar al usuario antes de enviar nada; el servidor la
vuelve a aplicar, que es la comprobacion que cuenta. Al ser la misma funcion en
los dos lados, la regla no puede diferir.
"""

import re

MIN_PASSWORD_LENGTH = 12


def check_password_policy(password: str) -> list[str]:
    """Devuelve la lista de reglas que incumple la contrasena; vacia si es valida."""
    if not isinstance(password, str):
        return ["la contrasena debe ser texto"]

    errores = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errores.append(f"debe tener al menos {MIN_PASSWORD_LENGTH} caracteres")
    if not any(c.isupper() for c in password):
        errores.append("debe contener al menos una mayuscula")
    if not any(c.islower() for c in password):
        errores.append("debe contener al menos una minuscula")
    # Solo 0-9: isdigit() aceptaria tambien cosas como '²'
    if not any("0" <= c <= "9" for c in password):
        errores.append("debe contener al menos un digito")
    return errores


def check_username(username: str) -> bool:
    """De 3 a 32 caracteres, solo minusculas ASCII, digitos y '_'."""
    if not isinstance(username, str):
        return False
    # fullmatch exige que encaje el texto entero (con ^...$ colaria "pablo\n")
    return bool(
        re.fullmatch(r"[a-z0-9_]{3,32}", username)
    )  # True si el nombre entero cumple el patron (Match); False si no (None)
