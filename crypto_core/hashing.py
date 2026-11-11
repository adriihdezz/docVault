from cryptography.hazmat.primitives import hashes


def calculate_hash(message: bytes) -> bytes:
    # Genero el contexto para calcular el hash con SHA256
    context = hashes.Hash(hashes.SHA256())

    # Meto el mensaje en la funcion hash
    context.update(message)

    # Obtengo el hash del mensaje
    message_hash = context.finalize()

    return message_hash
