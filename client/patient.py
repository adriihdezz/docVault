# CLI del paciente (§1.2, §2.2, §2.6): se lanza desde la raiz con python -m client.patient

import getpass
import sys

from client.connection import Connection, leer_clave_servidor, login
from common import validation
from crypto_core.channel import HandshakeError
from server.server import RUTA_DB, Server


# El paciente se registra solo (§2.2): elijo yo mis datos y soy paciente, no
# hace falta administrador ni certificado. La contraseña viaja ya cifrada por
# el canal del handshake: nunca en claro
def registro(conn, server):
    username = input("Usuario: ").strip()
    password = getpass.getpass("Contraseña: ")
    repeticion = getpass.getpass("Repite la contraseña: ")

    if password != repeticion:
        print("Las contraseñas no coinciden")
        return

    # Las mismas reglas que comprobara el servidor: asi aviso sin gastar
    # un viaje y sin que el server sepa ni que lo he intentado
    if not validation.check_username(username):
        print("Nombre de usuario no valido: de 3 a 32 caracteres, solo minusculas, digitos y '_'")
        return

    fallos = validation.check_password_policy(password)
    if fallos:
        print("Contrasena no valida: " + ", ".join(fallos))
        return

    # El servidor vuelve a comprobarlo todo: lo que cuenta es su comprobacion
    respuesta = conn.enviar(server.registro, username=username, password=password)
    if respuesta["ok"]:
        print("Registrado. Ya puedes iniciar sesion")
    else:
        print(f"Error: {respuesta['error']}")


# Mi historial: no mando NINGUN dato. El servidor mira la sesion y me da el
# mio; aqui no puedo pedir el de nadie mas ni cambiando la peticion (§2.6)
def ver_historial(conn, server):
    respuesta = conn.enviar(server.historial)
    if not respuesta["ok"]:
        print(f"Error: {respuesta['error']}")
        return

    recetas = respuesta["datos"]["recetas"]
    if not recetas:
        print("No tienes recetas")
        return

    for item in recetas:
        # Una corrupta no trae contenido: alguien toco la base de datos y
        # el servidor se niega a devolver datos que no puede garantizar
        if item.get("corrupta"):
            print(f"\n[CORRUPTA] Receta {item['id']}: los datos guardados se han manipulado")
            continue

        r = item["receta"]
        print(f"\nReceta {r['id']}")
        print(f"  Medicamento: {r['medicamento']}  Dosis: {r['dosis']}  Pauta: {r['pauta']}")
        print(f"  Medico: {r['medico']}  Emitida: {r['fecha_emision']}")
        print(f"  Caduca: {r['fecha_caducidad']}")


# Menu con sesion de paciente
def menu(conn, server):
    while True:
        print()
        print("1. Ver mi historial")
        print("2. Cerrar sesion")
        opcion = input("Opcion: ").strip()

        if opcion == "1":
            ver_historial(conn, server)

        # Logout primero: el server borra sesion y canal y nadie hereda mi rol
        elif opcion == "2":
            conn.enviar(server.logout)
            print("Sesion cerrada")
            break

        else:
            print(f"Opcion no valida: {opcion}")


# Arranco el server en mi proceso, leo el ancla de confianza y muestro el menu sin sesion
def main():
    server = Server.load(RUTA_DB)

    clave_servidor = leer_clave_servidor()
    if clave_servidor is None:
        server.conn.close()
        sys.exit(1)

    while True:
        print()
        print("1. Registrarse")
        print("2. Iniciar sesion")
        print("3. Salir")
        opcion = input("Opcion: ").strip()

        # El registro tambien viaja cifrado: hace falta canal aunque no haya sesion
        if opcion in ("1", "2"):
            # Handshake nuevo en cada intento: el logout borra el canal
            try:
                conn = Connection(server, clave_servidor)
            except HandshakeError:
                print("El servidor no es quien dice ser: no le mando nada y salgo")
                server.conn.close()
                sys.exit(1)

            if opcion == "1":
                registro(conn, server)
            else:
                # Solo paso al menu si hay sesion y es de paciente
                usuario = login(conn, server, "paciente")
                if usuario is not None:
                    menu(conn, server)

        elif opcion == "3":
            break

        else:
            print(f"Opcion no valida: {opcion}")

    server.conn.close()


if __name__ == "__main__":
    main()
