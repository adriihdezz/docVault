# DocVault: plan de tareas por días

Del martes 17 al domingo 29 de noviembre. **La entrega es el domingo 29 a las 23:59.** Las referencias "§4.5" apuntan a `DocVault_plan.md`.

Este plan sale de `DocVault_plan.md` (cerrado el 17 de noviembre): si algo no cuadra, manda el plan. La dispensación, el TOTP y los pacientes asignados quedan fuera del alcance.

Hecho antes del día 1: `crypto_core/symmetric.py` (AES-GCM), `crypto_core/asymmetric.py` (ECDSA y ECDH) con sus tests, `.gitignore` con bases de datos, claves, las carpetas `trust/` y `data/`, carpetas de §6 y `DocVault_plan.md` revisado y cerrado.

Cada tarea tiene dos partes:

- **Qué hay que implementar:** la idea del diseño, qué problema resuelve y por qué se hace así.
- **Qué hay que hacer en el código:** carpeta, archivo, funciones y tests.

Los nombres de funciones son una propuesta para que los dos sepáis qué va a llamar el otro. Se pueden cambiar al implementar, pero avisando al otro.

Tres reglas:

- Cada cosa que se mete lleva sus tests y un commit con los tests en verde.
- Al acabar el día, cada uno revisa lo del otro y le añade un test negativo. Así los dos entendéis todo para la defensa.
- Nunca se suben bases de datos, keystores ni claves.

## Resumen

| Día | Pablo | Adrián | Juntos |
| --- | --- | --- | --- |
| **1** · mar 17 | Renombrado PEP 8, Argon2id y `requirements.txt` | HMAC-SHA256 propio | Commit de documentación |
| **2** · mié 18 | HKDF | Log encadenado con HMAC | Fusionar `hashing.py` |
| **3** · jue 19 | PKCS#8 y keystore con frase de paso | CSR y certificado de la CA | - |
| **4** · vie 20 | Secreto maestro y DEK envuelta | Emisión y verificación de certificados | Explicación cruzada |
| **5** · sáb 21 | Cifrado con nonce dado, marcos del socket, cifrado del canal | `ca.py`, inicio del handshake | Acordar la interfaz del canal |
| **6** · dom 22 | Descifrado del canal con anti-replay | Verificación del servidor y claves de sesión | **Control: el canal funciona** |
| **7** · lun 23 | `common/`: validación, protocolo, receta | `server/db.py` | `server.py init` y arranque |
| **8** · mar 24 | Registro y login con bloqueo | Log del servidor y `admin.py` | Bucle del servidor (lo primero) |
| **9** · mié 25 | Recetas cifradas e historial | Alta de receta y veredicto del farmacéutico | **Control: una receta entra y se recupera** |
| **10** · jue 26 | `client/main.py` y `client/doctor.py` | `client/patient.py` y `client/pharmacist.py` | Demostración completa |
| **11** · vie 27 | Tests de integración, logs, `except` | Tests de integración, logs, `except`, README | README en carpeta limpia. **Último día de código** |
| **12** · sáb 28 | Memoria | Memoria | Propósito y estructura |
| **13** · dom 29 | Corregir memoria de Adrián | Corregir memoria de Pablo | Entrega antes de las 20:00 |

---

## Día 1 · martes 17

### Pablo

**1. Renombrado PEP 8**

*Qué hay que implementar.* El resto del proyecto usa nombres en inglés, en minúsculas y con guiones bajos (`encrypt`, `sign`, `check_sign`). `symmetric.py` es el único que no lo sigue, y hay que cambiarlo antes de que `key_manager.py` y `server.py` empiecen a llamarlo.

*Qué hay que hacer en el código.*
- `crypto_core/symmetric.py`: `generarClave` → `generate_key` y `fullCipher` → `full_cipher` (también en el comentario de la línea 6).
- `tests/test_symmetric.py`: las tres llamadas a `generarClave`.
- `tests/test_asymmetric.py`: corregir el comentario de la línea 13 (`python -m unittest tests.test_asymmetric -v`) y quitar el `import ec` que no se usa.

**2. Contraseñas con Argon2id (§4.1)**

*Qué hay que implementar.* El servidor no guarda contraseñas, sino `Argon2id(password, sal)`. Argon2id es lento y gasta mucha memoria a propósito: quien robe la base de datos no puede probar millones de contraseñas por segundo, ni siquiera con GPU. La sal aleatoria de 16 bytes por usuario hace que no sirvan tablas precalculadas y que dos usuarios con la misma contraseña tengan hashes distintos. La comparación se hace en tiempo constante para no dar pistas por el tiempo de respuesta. La misma derivación se usará para la KEK de los keystores y para el secreto maestro del servidor.

*Qué hay que hacer en el código.* En `crypto_core/hashing.py`:
- `generate_salt(length=16) -> bytes`, con `secrets.token_bytes`.
- `derive_key_from_password(password: str, salt: bytes, length=32, iterations=3, memory_cost=65536, lanes=4) -> bytes`, con `Argon2id` de `cryptography.hazmat.primitives.kdf.argon2` (`memory_cost` va en KiB: 65536 = 64 MiB).
- `verify_password(password, salt, expected_hash, **params) -> bool`, con el `verify` de Argon2id, que compara en tiempo constante y lanza `InvalidKey` si no coincide.

En `tests/test_hashing.py` (con parámetros bajos, por ejemplo `memory_cost=1024`, `iterations=1`): la misma contraseña verifica, una contraseña distinta no, la misma contraseña con otra sal da otro hash y dos llamadas a `generate_salt` dan sales distintas.

**3. `requirements.txt` (§9)**

*Qué hay que implementar.* Argon2id solo está en `cryptography` 44.0 o posterior. La versión se fija para que la instalación desde cero dé siempre lo mismo.

*Qué hay que hacer en el código.* `requirements.txt` en la raíz con `cryptography==<versión instalada, ≥ 44.0>` (ver con `pip show cryptography`).

### Adrián

**HMAC-SHA256 propio (§4.4)**

*Qué hay que implementar.* El log del servidor tiene que detectar si alguien lo modifica. Para eso cada entrada lleva un HMAC: un resumen que solo puede calcular quien tenga la clave. El plan pide implementarlo a mano según el RFC 2104, sobre `hashlib`, para explicarlo en la defensa: `HMAC(K, m) = H((K ⊕ opad) ‖ H((K ⊕ ipad) ‖ m))`. La verificación tiene que ser en tiempo constante.

*Qué hay que hacer en el código.* En `crypto_core/hashing.py`:
- `hmac_sha256(key: bytes, message: bytes) -> bytes`: si la clave mide más de 64 bytes se resume con SHA-256; después se rellena con ceros hasta 64 bytes y se aplican `ipad = 0x36` y `opad = 0x5c`.
- `verify_hmac(key, message, tag) -> bool`, con `hmac.compare_digest`.

En `tests/test_hashing.py`: comparar el resultado con `hmac.new(key, msg, hashlib.sha256)` para claves cortas, de 64 bytes y largas; los vectores del RFC 4231; mensaje con un bit cambiado y clave distinta, que no deben verificar.

### Juntos

- Hacer el commit de los cambios de documentación y estructura.

---

## Día 2 · miércoles 18

### Pablo

**Derivación de claves con HKDF (§4.7)**

*Qué hay que implementar.* El servidor tiene un único secreto maestro, y de él saca tres claves distintas: la KEK de la DEK, la clave HMAC del log y la clave de su keystore. El canal también saca de un único secreto ECDH las claves de cada sentido. HKDF-SHA256 hace esa separación: con el mismo secreto y un `info` distinto, salen claves independientes. Así ninguna clave se reutiliza en dos contextos.

*Qué hay que hacer en el código.* En `crypto_core/hashing.py`:
- `hkdf_derive(secret: bytes, salt: bytes | None, info: bytes, length=32) -> bytes`, con `HKDF` de `cryptography.hazmat.primitives.kdf.hkdf` y `hashes.SHA256()`.

En `tests/test_hashing.py`: mismos datos dan la misma clave; `info` distinto da otra clave; sal distinta da otra clave; la longitud pedida se respeta.

### Adrián

**Log encadenado (§4.4)**

*Qué hay que implementar.* Un HMAC por entrada detecta que se ha cambiado una entrada, pero no que se ha borrado o se ha metido una en medio. Por eso cada HMAC incluye también el HMAC de la entrada anterior (§4.4): `hmac_i = HMAC(K, id ‖ fecha ‖ usuario ‖ evento ‖ hmac_{i-1})`. Si se borra, inserta o reordena una entrada en medio, la cadena deja de cuadrar a partir de ahí. La primera entrada usa 32 bytes a cero como "anterior".

*Qué hay que hacer en el código.* En `crypto_core/hashing.py`:
- `chain_hmac(key, entry: bytes, previous_hmac: bytes) -> bytes`: `hmac_sha256(key, entry + previous_hmac)`, donde `entry` = `id ‖ fecha ‖ usuario ‖ evento`.
- `verify_chain(key, entries: list[tuple[bytes, bytes]]) -> int | None`: recibe pares `(entrada, hmac)` en orden y devuelve el índice de la primera entrada rota, o `None` si toda la cadena es correcta.

En `tests/test_hashing.py`: cadena correcta; entrada modificada; entrada borrada; entrada insertada; dos entradas intercambiadas; clave distinta.

### Juntos

Fusionar los cambios de los dos en `hashing.py` y que cada uno explique al otro lo que ha hecho.

---

## Día 3 · jueves 19

### Pablo

**Keystore cifrado con frase de paso (§4.7, decisión 10)**

*Qué hay que implementar.* La clave privada del médico (y la de la CA) nunca puede estar en claro en disco. Se exporta a PKCS#8 y se cifra con nuestro propio AES-256-GCM. La clave de ese cifrado (KEK) se deriva con Argon2id de una frase de paso que elige el dueño, con una sal propia. El fichero queda con permisos `600` (el del médico en `client/data/`, el de la CA en `ca/data/`, §6). Para usarla, se pide la frase de paso, se descifra en memoria, se firma y se descarta. El servidor reutiliza el cifrado de la clave, pero con una KEK sacada de HKDF en vez de una frase de paso (día 4).

*Qué hay que hacer en el código.*
- `crypto_core/asymmetric.py`:
  - `private_key_to_pkcs8(private_key) -> bytes` y `private_key_from_pkcs8(data) -> private_key`, en DER y sin cifrar (el cifrado lo pone `key_manager.py`).
  - `public_key_to_pem(public_key) -> bytes` y `public_key_from_pem(data)`, para exportar la clave pública del servidor a `client/trust/`.
- `crypto_core/key_manager.py`:
  - `protect_private_key(private_key, kek: bytes) -> dict`: PKCS#8 cifrado con `symmetric.encrypt`; devuelve `nonce` y `cifrado` (= `ciphertext ‖ tag`, §5).
  - `unprotect_private_key(blob: dict, kek) -> private_key`.
  - `save_keystore(path, private_key, passphrase: str, **argon_params)`: genera la sal, deriva la KEK con `derive_key_from_password`, protege la clave, escribe JSON con `sal`, `nonce` y `cifrado` en base64 y hace `os.chmod(path, 0o600)`.
  - `load_keystore(path, passphrase, **argon_params) -> private_key`. Con una frase incorrecta, `InvalidTag`.
- `tests/test_key_manager.py`: ida y vuelta; frase incorrecta; byte del fichero cambiado; permisos `600` (con `skipIf` en Windows).

### Adrián

**CSR del médico y certificado de la CA (§2.3)**

*Qué hay que implementar.* La clave pública de un médico no sirve de nada si no se sabe de quién es. El médico genera una CSR (solicitud de certificado) con su nombre, su número de colegiado y su clave pública, firmada con su clave privada: eso demuestra que tiene la privada. La CA, que tiene su propio certificado autofirmado, comprobará esa firma antes de emitir. El nombre va en `commonName` y el colegiado en `serialNumber` del sujeto.

*Qué hay que hacer en el código.* En `crypto_core/certificates.py`:
- `create_csr(private_key, nombre: str, colegiado: str) -> x509.CertificateSigningRequest`, con `NameOID.COMMON_NAME` y `NameOID.SERIAL_NUMBER`, firmada con SHA-256.
- `verify_csr(csr) -> bool`, con `csr.is_signature_valid`.
- `create_ca_certificate(ca_private_key, nombre="DocVault CA", dias=3650) -> x509.Certificate`: autofirmado, con `BasicConstraints(ca=True)`.
- `to_pem(obj) -> bytes`, `csr_from_pem(data)` y `certificate_from_pem(data)`.
- `get_nombre(cert_o_csr) -> str` y `get_colegiado(cert_o_csr) -> str`.

En `tests/test_certificates.py`: CSR válida; CSR con el colegiado cambiado después de firmar; el certificado de la CA es autofirmado y tiene `ca=True`.

---

## Día 4 · viernes 20

### Pablo

**Secreto maestro y DEK envuelta (§4.2, §4.7)**

*Qué hay que implementar.* El servidor necesita tres secretos al arrancar: la DEK con la que cifra las recetas, su clave de firma y la clave HMAC del log. Ninguno está en claro en disco: se deriva un secreto maestro con Argon2id de una contraseña que se teclea al arrancar, con una sal guardada en `claves_servidor`. De ese secreto salen con HKDF tres claves (`storage-kek`, `log-hmac`, `keystore`). La DEK es aleatoria y se guarda envuelta (cifrada) con `storage-kek`; la clave de firma del servidor, cifrada con `keystore`. Las dos van en `claves_servidor` (§5). Así, cambiar la contraseña maestra solo obliga a reenvolver la DEK, y las recetas no se tocan.

*Qué hay que hacer en el código.* En `crypto_core/key_manager.py`:
- `derive_master_secret(master_password: str, salt: bytes, **argon_params) -> bytes`.
- `derive_server_keys(master_secret) -> dict`, con `storage_kek`, `log_hmac` y `keystore`, cada una con `hkdf_derive` y su `info`.
- `wrap_dek(dek, kek) -> dict` y `unwrap_dek(wrapped: dict, kek) -> bytes`, con `nonce` y `cifrado` (= `ciphertext ‖ tag`).

En `tests/test_key_manager.py`: contraseña maestra incorrecta (no se puede desenvolver la DEK); DEK envuelta manipulada; las tres claves derivadas son distintas entre sí; la misma contraseña y sal dan el mismo secreto.

### Adrián

**Emisión y verificación de certificados (§2.3, §2.7)**

*Qué hay que implementar.* La CA firma un certificado X.509 con los datos de la CSR y una validez de 2 años. Quien recibe un certificado (el servidor, `admin.py` o el farmacéutico) comprueba que lo firmó nuestra CA y que está en vigor. Si no, tiene que decir por qué, porque el farmacéutico debe ver el motivo del error. El servidor comprueba la vigencia en el momento actual; el farmacéutico, en la fecha de emisión de la receta (§2.7, decisión 15).

*Qué hay que hacer en el código.* En `crypto_core/certificates.py`:
- `issue_certificate(csr, ca_cert, ca_private_key, dias=730) -> x509.Certificate`: comprueba antes la firma de la CSR, copia el sujeto y la clave pública y pone un número de serie aleatorio.
- `class CertificateError(Exception)`, con el motivo en el mensaje.
- `verify_certificate(cert, ca_cert, now=None) -> None`: lanza `CertificateError("emisor desconocido")`, `"firma no válida"`, `"caducado"` o `"aún no válido"`. El parámetro `now` permite comprobar la vigencia en una fecha concreta: lo usa el farmacéutico con la fecha de emisión, y los tests para probar fechas.

En `tests/test_certificates.py`: certificado autofirmado por el médico; certificado de otra CA; caducado; aún no válido; CSR alterada (la CA no debe emitir).

### Juntos

Explicación cruzada de `key_manager.py` y `certificates.py`.

---

## Día 5 · sábado 21

### Juntos (antes de empezar)

Acordar qué devuelve el handshake y qué recibe la capa de mensajes: los nombres de los campos de `client_hello` y `server_hello` y el diccionario de claves de sesión. El formato del marco y la AAD ya están fijados en §4.5.

### Pablo

**1. Cifrado con nonce dado (§4.5, paso 5)**

*Qué hay que implementar.* En el canal, el nonce de cada mensaje no es aleatorio, sino `IV ⊕ contador`. Así nunca se repite dentro de una conexión (como en TLS 1.3). `encrypt` siempre genera el nonce al azar, así que hace falta otra función que lo reciba. Va aparte para que nadie pase un nonce fijo por error al cifrar la base de datos o un keystore.

*Qué hay que hacer en el código.* En `crypto_core/symmetric.py`:
- `encrypt_with_nonce(key, nonce: bytes, plaintext, aad=None) -> dict`. Comprueba que el nonce mide 12 bytes. `encrypt` no se toca.

En `tests/test_symmetric.py`: con el mismo nonce el resultado es determinista; `decrypt` lo descifra; un nonce de otro tamaño lanza `ValueError`.

**2. Marcos del socket (§4.5)**

*Qué hay que implementar.* TCP entrega un flujo de bytes, no mensajes. Cada mensaje se manda como 4 bytes con su longitud y después los datos. El receptor lee exactamente esa cantidad y rechaza un mensaje mayor que el máximo antes de reservar memoria.

*Qué hay que hacer en el código.* En `common/protocol.py`:
- `MAX_FRAME = 1_048_576` (1 MiB).
- `send_frame(sock, data: bytes)`, con `struct.pack(">I", len(data))` y `sock.sendall`.
- `recv_frame(sock) -> bytes`, con un `_recv_exact(sock, n)` que repite `recv` hasta tener `n` bytes. Si la conexión se cierra a medias, `ConnectionError`; si la longitud supera `MAX_FRAME`, `ValueError`.

En `tests/test_protocol.py`, con `socket.socketpair()`: ida y vuelta; varios mensajes seguidos; mensaje vacío; longitud mayor que el máximo; conexión cerrada a medias.

**3. Cifrado de los mensajes del canal (§4.5, paso 5)**

*Qué hay que implementar.* Tras el handshake, cada sentido tiene su clave y su IV. Cada mensaje lleva un contador que empieza en 0 y sube de uno en uno. Con él se forma el nonce (`IV ⊕ contador`) y va en la AAD, de modo que si alguien cambia el contador, el tag falla.

*Qué hay que hacer en el código.* En `crypto_core/channel.py`:
- `class SecureChannel`, construida con `send_key`, `send_iv`, `recv_key`, `recv_iv`.
- `encrypt_message(self, plaintext: bytes) -> bytes`: nonce = `IV ⊕ contador` (contador en 12 bytes big-endian) y AAD = la cabecera del marco (§4.5): `longitud (4 bytes) ‖ contador (8 bytes)`, donde `longitud` = `len(contador ‖ ciphertext ‖ tag)`, el mismo valor que escribirá `send_frame`. Devuelve `contador (8 bytes) ‖ ciphertext ‖ tag`.

`channel.py` no importa `common` (regla de §6): calcula la longitud él mismo (`8 + len(plaintext) + 16`), devuelve bytes, y quien lo usa los manda con `send_frame`.

### Adrián

**1. `ca/ca.py` (§2.3)**

*Qué hay que implementar.* La CA es un programa aparte que se ejecuta en otro equipo. `init` crea su par de claves, guarda la privada en un keystore con frase de paso y exporta su certificado para copiarlo en `client/trust/` y en `server/trust/` (§6). `emitir` recibe la CSR de un médico, enseña nombre y colegiado para que la CA los compare con los documentos, y si se confirma emite el certificado.

*Qué hay que hacer en el código.* En `ca/ca.py`, con `argparse`, ejecutado como `python -m ca.ca`:
- `init`: `generate_private_public_key`, `save_keystore` (de Pablo) en `ca/data/ca_keystore.json`, `create_ca_certificate` y escritura de `ca/data/ca_cert.pem`.
- `emitir <csr.pem> <salida.pem>`: `load_keystore`, `verify_csr`, muestra nombre y colegiado, pide confirmación y llama a `issue_certificate`.

**2. Inicio del handshake (§4.5, pasos 1 y 2)**

*Qué hay que implementar.* Cliente y servidor acuerdan una clave con ECDH efímero sobre P-256: cada conexión usa un par de claves nuevo, así que robar después la clave del servidor no permite leer conversaciones pasadas. El cliente manda `yA` y un nonce `N_C` de 32 bytes. El servidor responde con `yB`, `N_S` y la firma con su clave a largo plazo de `"DocVault-v1" ‖ yA ‖ yB ‖ N_C ‖ N_S`. `yA` e `yB` van en formato SEC1 sin comprimir (65 bytes) y los nonces miden 32: como todas las piezas tienen tamaño fijo, esa concatenación solo se puede leer de una forma. Los mensajes del handshake van en marcos sin cifrar, `[4 B longitud][datos]` (§4.5).

*Qué hay que hacer en el código.* En `crypto_core/channel.py`:
- `transcript(yA: bytes, yB: bytes, n_c: bytes, n_s: bytes) -> bytes`.
- `client_hello() -> tuple[private_key, dict]`: genera el par efímero y `N_C`; devuelve la privada y `{"yA", "n_c"}` en bytes (`public_key_to_bytes`).
- `server_hello(server_signing_key, hello: dict) -> tuple[private_key, dict]`: genera `yB` y `N_S`, firma el transcript con `asymmetric.sign` y devuelve la privada efímera y `{"yB", "n_s", "firma"}`.

---

## Día 6 · domingo 22

### Pablo

**Descifrado del canal con anti-replay (§4.5, paso 5)**

*Qué hay que implementar.* El receptor lleva su propio contador de lo que espera recibir. Si llega un mensaje con un contador distinto, es repetido o está desordenado y se rechaza antes de descifrarlo. Como cada sentido tiene su propia clave, un mensaje que se devuelve al que lo envió (reflejado) tampoco descifra.

*Qué hay que hacer en el código.* En `crypto_core/channel.py`:
- `SecureChannel.decrypt_message(self, frame: bytes) -> bytes`: separa el contador, lo compara con el esperado (si no coincide, `ReplayError`), rearma la AAD (`len(frame)` en 4 bytes ‖ contador), descifra con `decrypt` (si falla, `InvalidTag`) y sube el contador.

En `tests/test_channel.py`, negativos del handshake de Adrián: servidor falso (firma con otra clave); transcript con un byte cambiado; firma de una conexión anterior reutilizada con otros `N_C`.

### Adrián

**Verificación del servidor y claves de sesión (§4.5, pasos 3 y 4)**

*Qué hay que implementar.* ECDH por sí solo no impide un man in the middle: un atacante podría hacer un ECDH con cada lado. Por eso el cliente comprueba la firma del servidor con la clave pública que tiene en `client/trust/`, y si no es válida corta la conexión. Como la firma cubre `yA` y `N_C`, que son nuevos en cada conexión, no se puede reutilizar una firma vieja. Después, los dos calculan el secreto compartido y derivan con HKDF (sal `N_C ‖ N_S`, `info="channel"`) una clave y un IV para cada sentido.

*Qué hay que hacer en el código.* En `crypto_core/channel.py`:
- `class HandshakeError(Exception)`.
- `verify_server_hello(server_public_key, yA, yB, n_c, n_s, firma) -> None`: rearma el transcript y llama a `asymmetric.check_sign`. Si falla, `HandshakeError`.
- `derive_session_keys(shared_secret, n_c, n_s) -> dict`: un único `hkdf_derive` de 88 bytes partido en `c2s_key` (32), `c2s_iv` (12), `s2c_key` (32) y `s2c_iv` (12).
- `client_channel(keys) -> SecureChannel` y `server_channel(keys) -> SecureChannel`, cada uno con las claves de envío y recepción en el orden correcto.

En `tests/test_channel.py`, negativos de la capa de Pablo: mensaje repetido; mensaje modificado; dos mensajes en orden inverso; mensaje reflejado al que lo envió.

### Juntos

En `tests/test_channel.py`: handshake completo entre un cliente y un servidor de prueba y mensajes en los dos sentidos.

**Control: el canal tiene que funcionar hoy.** Si no, el día 7 se dedica a cerrarlo.

---

## Día 7 · lunes 23

### Pablo

**1. Validación de entradas (§2.2)**

*Qué hay que implementar.* La política de contraseñas se comprueba en el cliente (para avisar al usuario) y otra vez en el servidor (que es lo que cuenta), y tiene que ser la misma regla en los dos: mínimo 12 caracteres, con mayúscula, minúscula y dígito. El nombre de usuario también se valida para que no lleguen cadenas raras a la base de datos ni a los logs.

*Qué hay que hacer en el código.* En `common/validation.py`:
- `check_password_policy(password: str) -> list[str]`: lista de incumplimientos; vacía si es válida.
- `check_username(username: str) -> bool`: de 3 a 32 caracteres, `[a-z0-9_]`.

En `tests/test_validation.py`: un caso por regla incumplida y uno válido.

**2. Tipos de mensaje (§4.5, decisión 6)**

*Qué hay que implementar.* Dentro del canal, cada mensaje es un JSON con un campo `tipo`. El servidor reparte cada mensaje a su función según ese campo y comprueba los permisos en un único sitio (§1.3). Las respuestas tienen siempre la misma forma.

*Qué hay que hacer en el código.* En `common/protocol.py`:
- Constantes: `REGISTRO`, `LOGIN`, `LOGOUT`, `CREAR_RECETA`, `HISTORIAL`, `VEREDICTO`. Ver el historial es la misma acción para los tres roles (§1.3).
- `make_request(tipo, **datos) -> bytes` y `parse_message(data: bytes) -> dict`: JSON en UTF-8; si falta `tipo` o no es conocido, `ValueError`.
- `make_response(ok: bool, datos=None, error=None) -> bytes`.

**3. Receta y JSON canónico (§4.3)**

*Qué hay que implementar.* El médico firma la receta, el servidor verifica esa firma y el farmacéutico la vuelve a verificar. Los tres tienen que convertir la receta exactamente a los mismos bytes, o una firma válida fallaría. Por eso solo hay una función de JSON canónico, la que fija §4.3.

*Qué hay que hacer en el código.* En `common/receta.py`:
- `CAMPOS`: paciente, medico, serie_cert, medicamento, dosis, pauta, fecha_emision, fecha_caducidad, id.
- `new_receta(paciente, medico, serie_cert, medicamento, dosis, pauta, fecha_caducidad) -> dict`: añade `id` (`uuid4`) y `fecha_emision`.
- `validate_receta(receta: dict) -> None`: están todos los campos y no hay campos de más; las fechas son válidas y la caducidad es posterior a la emisión. Que la fecha de emisión sea la actual lo comprueba el servidor al recibirla (día 9).
- `canonical_json(receta) -> bytes`: `json.dumps(receta, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')`.

En `tests/test_receta.py`: el mismo contenido en distinto orden da los mismos bytes; un campo que falta o que sobra.

### Adrián

**Base de datos (§5)**

*Qué hay que implementar.* SQLite con las cinco tablas de §5. Todas las consultas van parametrizadas (`?`), nunca montando la SQL con el texto del usuario, para evitar inyección SQL. Los datos cifrados se guardan con el tag pegado al final: `cifrado = ciphertext ‖ tag`.

*Qué hay que hacer en el código.* En `server/db.py`:
- `connect(path) -> sqlite3.Connection` (la base de datos va en `server/data/docvault.db`, §6) y `create_schema(conn)`. `recetas.id` es `TEXT PRIMARY KEY` (el UUID de la receta) y `recetas` no tiene columna `estado`.
- Usuarios: `create_user(conn, username, rol, salt, hash_password)`, `get_user(conn, username)` y `update_login_state(conn, user_id, intentos, bloqueado_hasta)`.
- Certificados: `add_certificate(conn, medico_id, colegiado, serie, cert_pem)`, `get_certificate(conn, medico_id)`, `colegiado_exists(conn, colegiado)` y `serie_exists(conn, serie)`.
- Recetas: `add_receta(conn, id, paciente_id, medico_id, enc: dict, fecha)` (junta `ciphertext + tag`), `receta_exists(conn, id)` y `get_recetas_by_paciente(conn, paciente_id) -> list[dict]` (devuelve `nonce`, `ciphertext` y `tag` separados).
- Log: `add_log_entry(conn, fecha, usuario, evento, hmac)` y `get_log(conn)`.
- Claves: `save_server_key(conn, nombre, sal, nonce, cifrado)` y `get_server_key(conn, nombre)`. Hay tres filas: `maestra`, `dek` y `firma_servidor` (§5).

En `tests/test_db.py`, con `":memory:"`: alta y lectura de cada tabla; `username`, `colegiado` y `serie` duplicados fallan; un nombre de usuario con `' OR 1=1 --` no devuelve nada.

### Juntos

**`server.py init` y arranque (§4.7)**

*Qué hay que implementar.* `init` se ejecuta una vez al instalar el servidor. Pide la contraseña maestra, genera la sal maestra, la DEK y el par de claves de firma, guarda en `claves_servidor` la sal (fila `maestra`), la DEK envuelta (fila `dek`) y la clave privada cifrada (fila `firma_servidor`), y exporta la clave pública para `client/trust/`. Al arrancar normalmente, pide la contraseña, rehace las derivaciones y desenvuelve la DEK. Si la contraseña es incorrecta, el tag falla y el servidor no arranca.

*Qué hay que hacer en el código.* En `server/server.py`, ejecutado como `python -m server.server`:
- `init_server(db_path, export_path)`: `getpass` dos veces, `generate_salt`, `derive_master_secret`, `derive_server_keys`, `symmetric.generate_key` para la DEK, `wrap_dek`, `generate_private_public_key`, `protect_private_key` con la clave `keystore`, guardado con `save_server_key` en las tres filas y `public_key_to_pem` a `server_public.pem`.
- `load_server(db_path) -> ServerState`: un objeto con `conn`, `dek`, `signing_key` y `log_key`. Con una contraseña incorrecta, mensaje claro y salida.

---

## Día 8 · martes 24

### Juntos (lo primero del día)

**Bucle del servidor (decisión 12)**

*Qué hay que implementar.* El servidor atiende a un cliente cada vez, sin hilos, para que dos escrituras a la vez no rompan SQLite ni la cadena del log. Por cada conexión: handshake, y después un bucle que recibe un marco, lo descifra, mira el `tipo`, comprueba que el rol de la sesión puede hacer eso y llama a la función que toca. La sesión (usuario y rol) vive solo en esa conexión y la pone el servidor, nunca el cliente (§1.3).

*Qué hay que hacer en el código.* En `server/server.py`:
- `serve(state, host="127.0.0.1", port=5000)`: `socket`, `bind`, `listen` y un `accept` cada vez.
- `handle_connection(state, sock)`: `recv_frame` del `client_hello`, `server_hello`, `calculate_shared_secret`, `derive_session_keys`, `server_channel`, y el bucle `recv_frame` → `decrypt_message` → `parse_message` → reparto.
- `HANDLERS = {tipo: (funcion, roles_permitidos)}`: si el rol de la sesión no está en `roles_permitidos`, respuesta de error sin llamar a la función. `REGISTRO` y `LOGIN` se permiten sin sesión.

### Pablo

**Registro y login (§2.2, §2.4)**

*Qué hay que implementar.* El paciente se registra solo y se comprueba en el servidor la política de contraseñas. En el login, si algo falla, el error es siempre el mismo ("usuario o contraseña incorrectos"), para no revelar si el usuario existe. Tras 5 fallos la cuenta se bloquea 5 minutos; al acabar el bloqueo o con un login correcto, los intentos vuelven a cero.

*Qué hay que hacer en el código.* En `server/server.py`:
- `handle_registro(state, session, datos)`: `check_username`, `check_password_policy`, usuario no existente, `generate_salt`, `derive_key_from_password` y `create_user` con rol `paciente`.
- `handle_login(state, session, datos)`: comprueba el bloqueo y lo reinicia si ya pasó; `verify_password`; actualiza `intentos` y `bloqueado_hasta`; si acierta, `session["usuario"]` y `session["rol"]`.
- `handle_logout(state, session, datos)`.

En `tests/test_integration.py` (con `ServerState` de prueba y Argon2id con parámetros bajos): login correcto; contraseña incorrecta; usuario inexistente con el mismo mensaje; bloqueo al quinto fallo; desbloqueo pasados 5 minutos (simulando la hora); registro con contraseña débil.

### Adrián

**`admin.py` (§2.3)**

**1. Log del servidor (§4.4)**

*Qué hay que implementar.* Cada evento del servidor (altas, recetas, consultas del historial, veredictos) se apunta en la tabla `log` con su HMAC encadenado. Lo necesitan `admin.py` hoy y los handlers del día 9.

*Qué hay que hacer en el código.* En `server/server.py`:
- `log_event(state, usuario, evento)`: lee el último HMAC (o 32 bytes a cero), `chain_hmac` con `state.log_key` y `add_log_entry`.

**2. `admin.py` (§2.3)**

*Qué hay que implementar.* Médicos y farmacéuticos no se registran solos: los da de alta el administrador en el equipo del servidor, con el servidor parado (§8). `admin.py` pide la contraseña maestra al arrancar, porque necesita la clave HMAC para registrar las altas en el log. Un médico solo se da de alta con un certificado válido de nuestra CA, y `admin.py` se niega si el certificado no es de la CA, si no está en vigor o si ya hay una cuenta con ese certificado o ese colegiado.

*Qué hay que hacer en el código.* En `server/admin.py`, ejecutado como `python -m server.admin`:
- Al arrancar: `load_server` (día 7) para tener la conexión y `log_key`.
- `alta_farmaceutico(state, username, password)`: las mismas validaciones y la misma función de hash que el registro, y `log_event`.
- `alta_medico(state, username, password, cert_pem, ca_cert)`: `verify_certificate`, `colegiado_exists`, `serie_exists`, `create_user` con rol `medico`, `add_certificate` y `log_event`.
- Menú con `argparse` y `getpass` para la contraseña inicial. El certificado de la CA se lee de `server/trust/ca_cert.pem`.

En `tests/test_integration.py`: certificado de otra CA; certificado caducado; colegiado repetido; certificado repetido.

---

## Día 9 · miércoles 25

### Pablo

**Recetas cifradas e historial (§4.2, §2.6, §5)**

*Qué hay que implementar.* Cada receta se guarda cifrada con la DEK. Lo que se cifra es el JSON `{receta, firma}`, para que el farmacéutico pueda volver a verificar la firma. La AAD es `id_receta ‖ username_paciente` en UTF-8 (§4.2): si alguien mueve un cifrado a la fila de otro paciente, el tag falla. Al leer, un registro cuyo tag falla se marca como corrupto, nunca se devuelven datos basura. El paciente solo ve su historial (el servidor usa el usuario de la sesión, no lo que manda el cliente); el médico y el farmacéutico pueden pedir el de cualquier paciente. Al farmacéutico se le envía además la firma y el certificado de cada receta para que la verifique (§2.7). Cada consulta se registra en el log (§2.6).

*Qué hay que hacer en el código.* En `server/server.py`:
- `store_receta(state, receta: dict, firma: bytes, paciente_id, medico_id)`: JSON con la firma en base64, `symmetric.encrypt` con AAD = `id ‖ username_paciente` y `add_receta`.
- `load_recetas(state, paciente_id) -> list[dict]`: descifra cada una; si hay `InvalidTag`, `{"id": ..., "corrupta": True}`.
- `handle_historial(state, session, datos)`: si el rol es `paciente`, usa `session["usuario"]` e ignora lo que venga en `datos`; si es `medico` o `farmaceutico`, usa `datos["paciente"]`. Para el farmacéutico añade a cada receta su firma y el `cert_pem` de la tabla `certificados`. Al final, `log_event` con quién consulta y de qué paciente.

En `tests/test_integration.py`: receta guardada y recuperada; tag cambiado en la base de datos (prueba negativa 3); cifrado movido a otro paciente; paciente que pide el historial de otro (prueba negativa 4).

### Adrián

**Alta de receta y veredicto del farmacéutico (§2.5, §2.7)**

*Qué hay que implementar.* Al recibir una receta, el servidor hace las seis comprobaciones de §2.5: certificado de la CA y en vigor; que es el de la cuenta del médico de la sesión y que el médico y el número de serie de la receta coinciden con él; firma sobre el JSON canónico; ID no repetido; paciente existente con rol paciente; fecha de emisión actual (con un margen de unos minutos) y caducidad posterior. Solo entonces la guarda y lo apunta en el log encadenado. El veredicto del farmacéutico también va al log.

*Qué hay que hacer en el código.* En `server/server.py`:
- `handle_crear_receta(state, session, datos)`: `verify_certificate`, comparar el certificado con `get_certificate(medico_id)` y el médico y la serie de la receta con la sesión y el certificado, `validate_receta`, `check_sign` sobre `canonical_json`, `receta_exists`, paciente existente con rol `paciente`, fecha de emisión actual, `store_receta` y `log_event`. Si algo falla, error con el motivo para el médico.
- `handle_veredicto(state, session, datos)`: `log_event`.
- Revisar los roles de `HANDLERS` con la tabla de §1.3.

En `tests/test_integration.py`: receta con la dosis cambiada tras firmar (prueba negativa 2); certificado de otro médico; médico de la receta distinto del de la sesión; ID repetido; fecha de emisión antigua; farmacéutico que intenta crear una receta.

### Juntos

**Control: una receta entra, se guarda cifrada y se recupera.** Si no, el día 10 por la mañana se dedica a cerrarlo.

---

## Día 10 · jueves 26

### Pablo

**Cliente: inicio y médico (§1.2, §2.1, §2.3, §2.5)**

*Qué hay que implementar.* El cliente lee la clave pública del servidor de `client/trust/`, conecta, hace el handshake y, si la firma del servidor no es válida, se cierra. El menú de inicio permite registrarse, iniciar sesión y dar de alta un médico: este genera su par de claves en local, sin conectar con el servidor, las guarda en su keystore y escribe la CSR para llevarla a la CA (todo en `client/data/`). El médico crea una receta, desbloquea su keystore con la frase de paso, firma el JSON canónico y la envía con su certificado.

*Qué hay que hacer en el código.*
- `client/main.py`, ejecutado como `python -m client.main`:
  - `connect(host, port) -> (sock, SecureChannel)`: `client_hello`, `verify_server_hello` con `client/trust/server_public.pem`, `derive_session_keys` y `client_channel`.
  - `request(sock, channel, tipo, **datos) -> dict`: `make_request`, `encrypt_message`, `send_frame`, `recv_frame`, `decrypt_message` y `json.loads`.
  - Menú de inicio: registro (con `check_password_policy` antes de enviar), login y alta de médico (`generate_private_public_key`, `save_keystore`, `create_csr` y escritura de la CSR en `client/data/`). Tras el login, llama al menú del rol.
- `client/doctor.py`:
  - `crear_receta(...)`: pide los campos, `new_receta` (con la serie del certificado de `client/data/`), `load_keystore` con `getpass`, `sign(canonical_json(receta))` y envía `CREAR_RECETA` con receta, firma y certificado.
  - `ver_historial(...)`: envía `HISTORIAL` con el paciente.

### Adrián

**Cliente: paciente y farmacéutico (§2.6, §2.7)**

*Qué hay que implementar.* El paciente ve su historial. El farmacéutico ve el historial de un paciente y su cliente verifica cada receta automáticamente en su propio equipo, sin fiarse del servidor (§2.7): certificado firmado por la CA y en vigor en la fecha de emisión; número de serie y médico de la receta iguales a los del certificado; paciente de la receta igual al pedido; firma válida con la clave del certificado; receta sin caducar. Muestra OK o ERROR con el motivo y manda el veredicto al servidor.

*Qué hay que hacer en el código.*
- `client/patient.py`: `menu(sock, channel)` y `ver_historial(...)`, que marca las recetas corruptas.
- `client/pharmacist.py`:
  - `menu(sock, channel)` y `ver_historial(...)`, que envía `HISTORIAL` y verifica cada receta recibida.
  - `verificar_receta(receta, firma, cert_pem, ca_cert, paciente_pedido) -> tuple[bool, str]`: `verify_certificate(cert, ca_cert, now=fecha_emision)`, serie y médico contra el certificado, paciente contra el pedido, `check_sign(cert.public_key(), canonical_json(receta), firma)` y fecha de caducidad. Devuelve el motivo si falla.
  - `enviar_veredicto(...)`.
  - Se carga `client/trust/ca_cert.pem` al arrancar.

### Juntos

Por la noche, demostración completa: init de la CA y del servidor, alta de médico y farmacéutico, registro de paciente, receta creada, historial y verificación en la farmacia. El servidor atiende a un cliente cada vez: cerrad un cliente antes de abrir el siguiente.

---

## Día 11 · viernes 27 · último día de código nuevo

### Pablo

- `tests/test_integration.py`: cada rol intenta lo que no le toca; registro de la base de datos manipulado; log manipulado (`verify_chain` lo detecta).
- `client/`: logs de depuración con `logging` que digan el algoritmo y la longitud de clave usados (por ejemplo "AES-256-GCM, clave de 256 bits"), nunca claves, contraseñas ni datos de recetas.
- Revisar todos los `except` del código de Adrián: ninguno vacío, ninguno que se trague un `InvalidTag` o un `InvalidSignature` y siga como si nada.

### Adrián

- `tests/test_integration.py`: receta reenviada (mismo ID); en la farmacia, certificado que no estaba en vigor en la fecha de emisión; receta de otro paciente; firma de una receta pegada a otra; servidor falso en el handshake (prueba negativa 5).
- `server/`: logs de depuración con el mismo criterio.
- Revisar todos los `except` del código de Pablo.
- `README.md`: instalación, `init` de la CA y del servidor, copia a `client/trust/` y `server/trust/`, `admin.py` con el servidor parado, lanzamiento con `python -m` desde la raíz y tests (§9).

### Juntos

- `tests/test_integration.py`: flujo completo de principio a fin.
- Probar el README clonando el repositorio en una carpeta limpia con un entorno virtual nuevo.

Si vais con retraso, lo primero que se recorta son los logs de depuración.

---

## Día 12 · sábado 28

En la memoria cada uno redacta lo que programó el otro; por eso está cruzado.

### Pablo

- Memoria: integridad y autenticidad, AES-GCM en reposo, certificados.
- Diagrama del handshake.
- Capturas de las pruebas negativas.

### Adrián

- Memoria: autenticación, canal seguro, firma digital y keystore.
- Diagramas de arquitectura y del flujo de la receta.
- Limitaciones (§8), librerías e instalación (§9).

### Juntos

Propósito y estructura interna.

---

## Día 13 · domingo 29 · entrega

No se escribe código: solo se arreglan fallos.

- **Pablo:** corregir los apartados de Adrián.
- **Adrián:** corregir los apartados de Pablo.
- **Juntos:** repasar que la memoria cubre todo `DocVault_plan.md` (algoritmos de §4, pruebas negativas de §7, limitaciones de §8, instalación de §9) y **entregar antes de las 20:00** para tener margen hasta las 23:59.

El ensayo de la defensa y las preguntas mutuas quedan para después de la entrega.

---

## Decisiones del día 1

| # | Decisión | Estado |
|---|---|---|
| 1 | Aprobar `DocVault_plan.md` y quitar "(pendiente de decidir)" de §4.2 | Aprobada (17 nov) |
| 2 | Carpeta `common/` (añadida a §6) | Aprobada |
| 3 | La clave pública del servidor y el certificado de la CA vienen con el cliente, en `client/trust/`. `init` los exporta y se copian ahí | Aprobada |
| 4 | El servidor arranca con una contraseña maestra (§4.7). Su sal se guarda en la tabla `claves_servidor` | Aprobada |
| 5 | Nonce del canal: `IV ⊕ contador`, como dice §4.5. Hace falta una función nueva en `symmetric.py` que acepte el nonce (tarea de Pablo del día 5) | Aprobada |
| 6 | Formato de los mensajes: 4 bytes de longitud y JSON con campo `tipo` | Aprobada |
| 7 | `N_C` y `N_S` del handshake: 32 bytes | Aprobada |
| 8 | Política de contraseñas: mínimo 12 caracteres con mayúscula, minúscula y dígito | Aprobada |
| 9 | Bloqueo tras 5 intentos: 5 minutos | Aprobada |
| 10 | La firma se guarda junto a la receta: lo que se cifra es un JSON `{receta, firma}`. La firma va fuera de la receta, no como un campo suyo | Aprobada |
| 11 | En el certificado, el nombre va en `commonName` y el número de colegiado en `serialNumber` del sujeto | Aprobada |
| 12 | Servidor iterativo, sin hilos: atiende a un cliente cada vez | Aprobada. Apuntada como limitación en §8 |

Las aprobadas ya están pasadas a `DocVault_plan.md` (17 de noviembre). Decidido además: al acabar el bloqueo los intentos vuelven a cero (§2.4) y los scripts se lanzan desde la raíz con `python -m` (§9). El tag de GCM se guarda pegado al final del cifrado, en la columna `cifrado` (§5). La AAD del canal es la cabecera del marco (longitud + contador), sin el tipo, que va cifrado dentro del JSON (§4.5). Todas las decisiones están aprobadas y el plan está cerrado.
