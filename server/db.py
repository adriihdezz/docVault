import os
import sqlite3

# El tag de GCM se guarda pegado al final de la columna "cifrado" (§5):
# al escribir se junta, al leer se separan los 16 ultimos bytes
TAMANO_TAG = 16


# ==================== Conexion y esquema ====================


def connect(path: str) -> sqlite3.Connection:
    """Abre la base de datos en autocommit y con filas legibles como dict.

    Los tests usan ":memory:" (base de datos entera en memoria). Para un
    fichero, se crea la carpeta si falta: la base de datos real va en
    server/data/docvault.db (§6, fuera de git).
    """
    if path != ":memory:":
        carpeta = os.path.dirname(path)
        if carpeta:
            os.makedirs(carpeta, exist_ok=True)

    # isolation_level=None es autocommit: cada sentencia sale a disco en el
    # momento. Asi las transacciones explicitas (el log del dia 8 abre un
    # BEGIN IMMEDIATE para que dos procesos no encadenen con el mismo hmac)
    # se gestionan fuera, sin pelearse con commits internos
    conn = sqlite3.connect(path, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


def create_schema(conn: sqlite3.Connection) -> None:
    """Crea las cinco tablas de §5 si todavia no existen."""
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            rol TEXT NOT NULL,
            salt BLOB NOT NULL,
            hash_password BLOB NOT NULL,
            intentos INTEGER NOT NULL DEFAULT 0,
            bloqueado_hasta REAL
        );

        CREATE TABLE IF NOT EXISTS certificados (
            medico_id INTEGER NOT NULL UNIQUE,
            colegiado TEXT NOT NULL UNIQUE,
            serie TEXT NOT NULL UNIQUE,
            cert_pem TEXT NOT NULL
        );

        -- recetas.id es el UUID que genera el cliente (§2.5), no un contador
        CREATE TABLE IF NOT EXISTS recetas (
            id TEXT PRIMARY KEY,
            paciente_id INTEGER NOT NULL,
            medico_id INTEGER NOT NULL,
            nonce BLOB NOT NULL,
            cifrado BLOB NOT NULL,
            fecha TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fecha TEXT NOT NULL,
            usuario TEXT NOT NULL,
            evento TEXT NOT NULL,
            hmac BLOB NOT NULL
        );

        -- Tres filas: maestra (la sal), dek (la DEK envuelta) y firma_servidor
        CREATE TABLE IF NOT EXISTS claves_servidor (
            nombre TEXT PRIMARY KEY,
            sal BLOB,
            nonce BLOB,
            cifrado BLOB
        );
        """
    )


# ==================== Usuarios (§2.2, §2.4) ====================


# Devuelve el id de la fila nueva: admin.py lo necesita para enlazar el
# certificado del medico con su cuenta
def create_user(
    conn: sqlite3.Connection, username: str, rol: str, salt: bytes, hash_password: bytes
) -> int:
    cursor = conn.execute(
        "INSERT INTO usuarios (username, rol, salt, hash_password) VALUES (?, ?, ?, ?)",
        (username, rol, salt, hash_password),
    )
    return cursor.lastrowid


def get_user(conn: sqlite3.Connection, username: str) -> dict | None:
    fila = conn.execute(
        "SELECT id, username, rol, salt, hash_password, intentos, bloqueado_hasta "
        "FROM usuarios WHERE username = ?",
        (username,),
    ).fetchone()
    return dict(fila) if fila is not None else None


def update_login_state(
    conn: sqlite3.Connection, user_id: int, intentos: int, bloqueado_hasta: float | None
) -> None:
    conn.execute(
        "UPDATE usuarios SET intentos = ?, bloqueado_hasta = ? WHERE id = ?",
        (intentos, bloqueado_hasta, user_id),
    )


# ==================== Certificados (§2.3) ====================


def add_certificate(
    conn: sqlite3.Connection,
    medico_id: int,
    colegiado: str,
    serie: str,
    cert_pem: str,
) -> None:
    conn.execute(
        "INSERT INTO certificados (medico_id, colegiado, serie, cert_pem) "
        "VALUES (?, ?, ?, ?)",
        (medico_id, colegiado, serie, cert_pem),
    )


def get_certificate(conn: sqlite3.Connection, medico_id: int) -> dict | None:
    fila = conn.execute(
        "SELECT medico_id, colegiado, serie, cert_pem "
        "FROM certificados WHERE medico_id = ?",
        (medico_id,),
    ).fetchone()
    return dict(fila) if fila is not None else None


def colegiado_exists(conn: sqlite3.Connection, colegiado: str) -> bool:
    fila = conn.execute(
        "SELECT 1 FROM certificados WHERE colegiado = ?", (colegiado,)
    ).fetchone()
    return fila is not None


def serie_exists(conn: sqlite3.Connection, serie: str) -> bool:
    fila = conn.execute(
        "SELECT 1 FROM certificados WHERE serie = ?", (serie,)
    ).fetchone()
    return fila is not None


# ==================== Recetas (§4.2, §5) ====================


# enc es el dict que sale de symmetric.encrypt: nonce, ciphertext y tag por
# separado. Aqui se juntan: la columna cifrado guarda ciphertext || tag (§5)
def add_receta(
    conn: sqlite3.Connection,
    id: str,
    paciente_id: int,
    medico_id: int,
    enc: dict,
    fecha: str,
) -> None:
    cifrado = enc["ciphertext"] + enc["tag"]
    conn.execute(
        "INSERT INTO recetas (id, paciente_id, medico_id, nonce, cifrado, fecha) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (id, paciente_id, medico_id, enc["nonce"], cifrado, fecha),
    )


def receta_exists(conn: sqlite3.Connection, id: str) -> bool:
    fila = conn.execute("SELECT 1 FROM recetas WHERE id = ?", (id,)).fetchone()
    return fila is not None


def get_recetas_by_paciente(conn: sqlite3.Connection, paciente_id: int) -> list[dict]:
    """Devuelve las recetas de un paciente con el tag ya separado, tal como
    lo necesita symmetric.decrypt para descifrarlas."""
    filas = conn.execute(
        "SELECT id, paciente_id, medico_id, nonce, cifrado, fecha "
        "FROM recetas WHERE paciente_id = ? ORDER BY fecha",
        (paciente_id,),
    ).fetchall()

    recetas = []
    for fila in filas:
        receta = dict(fila)
        cifrado = receta.pop("cifrado")
        # Los 16 ultimos bytes son el tag (§5): se separan al leer
        receta["ciphertext"] = cifrado[:-TAMANO_TAG]
        receta["tag"] = cifrado[-TAMANO_TAG:]
        recetas.append(receta)
    return recetas


# ==================== Log encadenado (§4.4) ====================


def add_log_entry(
    conn: sqlite3.Connection, fecha: str, usuario: str, evento: str, hmac: bytes
) -> None:
    conn.execute(
        "INSERT INTO log (fecha, usuario, evento, hmac) VALUES (?, ?, ?, ?)",
        (fecha, usuario, evento, hmac),
    )


# En orden: verify_chain recorre la cadena de la primera a la ultima entrada
def get_log(conn: sqlite3.Connection) -> list[dict]:
    filas = conn.execute(
        "SELECT id, fecha, usuario, evento, hmac FROM log ORDER BY id"
    ).fetchall()
    return [dict(fila) for fila in filas]


# ==================== Claves del servidor (§4.7) ====================


# nombre es la fila: "maestra" (solo sal), "dek" o "firma_servidor" (nonce y cifrado)
def save_server_key(
    conn: sqlite3.Connection, nombre: str, sal: bytes, nonce: bytes, cifrado: bytes
) -> None:
    conn.execute(
        "INSERT INTO claves_servidor (nombre, sal, nonce, cifrado) VALUES (?, ?, ?, ?)",
        (nombre, sal, nonce, cifrado),
    )


def get_server_key(conn: sqlite3.Connection, nombre: str) -> dict | None:
    fila = conn.execute(
        "SELECT nombre, sal, nonce, cifrado FROM claves_servidor WHERE nombre = ?",
        (nombre,),
    ).fetchone()
    return dict(fila) if fila is not None else None
