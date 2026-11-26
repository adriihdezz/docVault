# Paquete del servidor de DocVault. La CLI se ejecuta con python -m server.server

import logging
import os

# Los logs de depuracion (algoritmo y longitud de clave, nunca claves,
# contrasenas ni datos de recetas) estan apagados por defecto. Se encienden
# con DOCVAULT_DEBUG=1 en el entorno antes de lanzar cualquier CLI
if os.environ.get("DOCVAULT_DEBUG") == "1":
    logging.basicConfig(
        level=logging.DEBUG,
        format="%(levelname)s %(name)s: %(message)s",
    )
