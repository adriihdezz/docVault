# DocVault: plan de proyecto

Es una app (CLI) en Python con arquitectura cliente-servidor. Los pacientes consultan su historial, formado por sus recetas. Los médicos emiten recetas firmadas digitalmente con su propia clave. Los farmacéuticos buscan las recetas de un paciente y verifican la firma por su cuenta. Toda la comunicación viaja por un canal seguro implementado en el proyecto (sin TLS) y los datos se guardan cifrados. La conexión entre cliente y servidor se simula dentro del mismo proceso, sin sockets (sección 2.1): el canal seguro se implementa entero, como si hubiera una conexión real. Este documento recoge:

- Los usuarios y sus acciones
- Los flujos principales
- Las decisiones de diseño
- El diseño criptográfico
- El modelo de datos
- La organización del código
- Las pruebas
- Las limitaciones

---
## Índice

1. [[#1. Usuarios y acciones|Usuarios y acciones]]
2. [[#2. Flujos principales|Flujos principales]]
3. [[#3. Resumen de decisiones|Resumen de decisiones]]
4. [[#4. Diseño criptográfico|Diseño criptográfico]]
5. [[#5. Modelo de datos|Modelo de datos]]
6. [[#6. Organización del código|Organización del código]]
7. [[#7. Pruebas negativas|Pruebas negativas]]
8. [[#8. Limitaciones conocidas|Limitaciones conocidas]]
9. [[#9. Dependencias e instalación|Dependencias e instalación]]
---

## 1. Usuarios y acciones

#### 1.1 Roles

|Rol|Cómo se da de alta|Acciones|
|---|---|---|
|**Paciente**|Se registra él mismo desde su CLI|Consultar su historial (sus recetas)|
|**Médico**|Obtiene su certificado de la CA y el administrador lo da de alta presentando ese certificado|Ver el historial de cualquier paciente<br>Crear y firmar recetas|
|**Farmacéutico**|Lo da de alta el administrador|Ver el historial de un paciente (su cliente verifica la firma de cada receta)|
|**Administrador**|Acceso local al servidor (`admin.py`)|Dar de alta médicos y farmacéuticos|
|**CA**|Equipo separado del servidor (`ca.py`)|Emitir certificados de médicos|

#### 1.2 Menús del CLI

Hay una CLI por rol, como si cada uno tuviera su programa en su equipo:

|CLI|Sin sesión|Con sesión|
|---|---|---|
|**Paciente** (`python -m client.patient`)|Registrarse<br>Iniciar sesión<br>Salir|Ver mi historial<br>Cerrar sesión|
|**Médico** (`python -m client.doctor`)|Alta de médico (genera las claves y la CSR en local, sin llamar al servidor)<br>Iniciar sesión<br>Salir|Ver historial de un paciente<br>Crear y firmar receta<br>Cerrar sesión|
|**Farmacéutico** (`python -m client.pharmacist`)|Iniciar sesión<br>Salir|Ver historial de un paciente (verifica cada receta)<br>Cerrar sesión|

El usuario no elige el rol: tras el login, el servidor devuelve el rol de la cuenta. Si no es el de esa CLI, la CLI cierra la sesión y avisa. Esta comprobación es solo de uso; los permisos los comprueba siempre el servidor (sección 1.3).

#### 1.3 Control de acceso

Los permisos se comprueban siempre en el servidor, con la identidad de la sesión, nunca con datos que envía el cliente.

|Acción|Paciente|Médico|Farmacéutico|
|---|---|---|---|
|Ver su propio historial|Sí|-|-|
|Ver el historial de otro paciente|No|Sí|Sí|
|Crear una receta|No|Sí|No|
|Verificar la firma de una receta|No|No|Sí (en su cliente)|

Al farmacéutico el servidor le envía además la firma y el certificado de cada receta para que la verifique por su cuenta (sección 2.7). La verificación es la única acción que se hace en el cliente; su resultado se registra en el log del servidor.

## 2. Flujos principales

#### 2.1 Conexión (simulada)

Cliente y servidor se ejecutan en el mismo proceso, sin sockets. Cada CLI carga el servidor al arrancar (`Server.load`, que pide la contraseña maestra) y la "red" es una llamada a un método del servidor que recibe y devuelve bytes. Todo el protocolo se ejecuta igual que con una conexión real: el handshake, el cifrado de cada mensaje y el anti-replay (sección 4.5).

1. Al arrancar la CLI (y después de cada cierre de sesión), el cliente genera su `client_hello` y llama a `server.handshake(client_hello)`.
2. Se ejecuta el handshake ECDHE P-256: cliente y servidor intercambian sus claves públicas efímeras (`yA`, `yB`) y un nonce aleatorio de 32 bytes cada uno (`N_C`, `N_S`).
3. El servidor firma con ECDSA P-256 (con su clave privada a largo plazo) los valores del handshake: `"DocVault-v1" ‖ yA ‖ yB ‖ N_C ‖ N_S`.
4. El cliente verifica esa firma ECDSA con la clave pública del servidor, que lee de `client/trust/` al arrancar (la exporta `server.py init` y se copia ahí al instalar el cliente). Si no es válida, corta la conexión.
5. Ambos calculan el secreto compartido (ECDH) y derivan con HKDF las claves de sesión.
6. A partir de aquí, todos los mensajes van cifrados con AES-256-GCM. Cada acción es un método del servidor (`server.login`, `server.guardar_receta`...) que recibe el mensaje cifrado y devuelve la respuesta cifrada (sección 6).
7. Al cerrar sesión, el servidor borra la sesión y el canal. La siguiente sesión hace un handshake nuevo, con claves efímeras nuevas.

**Regla de la simulación:** entre cliente y servidor solo pasan bytes, nunca diccionarios ni objetos. El cliente no llama a funciones internas del servidor ni toca sus datos (base de datos, DEK, claves). Así todo lo que pasa entre los dos va realmente por el canal cifrado, y el diseño no cambia si un día se pone un socket en medio.

#### 2.2 Registro de paciente \*

1. El paciente elige usuario y password en el CLI.
2. El cliente comprueba la política de passwords y la envía por el canal seguro.
3. El servidor comprueba que el usuario no existe, comprueba la política de passwords, genera una sal y guarda `Argon2id(password, sal)`.

**Política de passwords:** mínimo 12 caracteres, con al menos una mayúscula, una minúscula y un dígito. La longitud es lo que más protege, por eso el mínimo es 12 y no 8. Cliente y servidor usan la misma función, en `common/validation.py`, para que la regla no pueda diferir entre los dos lados.

#### 2.3 Registro de médicos y farmacéuticos

No se registran desde el CLI: los da de alta el administrador. Un médico no puede darse de alta sin un certificado válido emitido por la CA.
La verificación de identidad de médicos y farmacéuticos se realiza de forma presencial y queda fuera del alcance del software. El sistema confía en que el administrador y la CA la han realizado correctamente.

`admin.py` se ejecuta en el equipo del servidor y escribe directamente en la base de datos. Al arrancar pide la contraseña maestra, porque necesita la clave HMAC para registrar las altas en el log (sección 4.4). Para comprobar los certificados de los médicos usa el certificado de la CA guardado en `server/trust/`, copiado ahí al instalar el servidor, igual que en `client/trust/`.

**<u>Farmacéuticos</u>**

1. El administrador comprueba la identidad del usuario fuera del sistema (DNI).
2. El administrador ejecuta `admin.py` e introduce el nombre de usuario, el rol `farmaceutico` y una password inicial que cumpla la política.
3. El servidor comprueba que el usuario no existe, genera una sal y guarda `Argon2id(password, sal)` con su rol. Es la misma función que en el registro de pacientes.
4. El administrador entrega las credenciales al usuario por un canal seguro (en persona).

**<u>Médicos</u>**

1. El médico ejecuta su CLI (`client.doctor`) y, sin iniciar sesión, elige "Alta de médico".
2. Su cliente genera un par de claves ECDSA P-256. La clave privada se guarda en su keystore, cifrada con AES-256-GCM y una KEK derivada con Argon2id de una frase de paso elegida por el médico. La clave privada nunca sale de su equipo.
3. El cliente genera una CSR (solicitud de certificado) con su nombre, su número de colegiado y su clave pública, firmada con su clave privada, y la guarda en un fichero. En el sujeto, el nombre va en `commonName` y el número de colegiado en `serialNumber` (campo estándar para identificadores del titular; la FNMT guarda ahí el DNI). Ojo: este `serialNumber` del sujeto no es el número de serie del certificado, que es otro dato.
4. La CA, en un equipo separado del servidor, comprueba la identidad del médico fuera del sistema (DNI y número de colegiado) y ejecuta `ca.py` sobre la CSR:
    1. Verifica la firma de la CSR, lo que demuestra que el solicitante tiene la clave privada.
    2. Comprueba que el nombre y el número de colegiado coinciden con los documentos presentados.
    3. Emite un certificado firmado con la clave de la CA, válido durante 2 años.
5. El médico guarda una copia del certificado en su cliente (lo enviará con cada receta) y entrega otra al administrador. El certificado es público y no hace falta protegerlo.
6. El administrador ejecuta `admin.py` con el nombre de usuario, el rol `medico`, una password inicial y el certificado. **`admin.py` se niega a crear la cuenta** si:
    1. el certificado no está firmado por la CA (se comprueba con el certificado de la CA de `server/trust/`);
    2. el certificado ha caducado o todavía no es válido;
    3. ya existe una cuenta asociada a ese certificado o a ese número de colegiado.
7. Si todo es correcto, el servidor guarda `Argon2id(password, sal)` con el rol `medico` y asocia a la cuenta el certificado y su número de serie.
8. El administrador entrega las credenciales al médico por un canal seguro (en persona).

#### 2.4 Inicio de sesión \*

1. El usuario introduce usuario y password, que viajan por el canal seguro.
2. El servidor recalcula Argon2id y compara.
3. Si falla, responde con un error genérico y suma un intento. Tras 5 intentos fallidos, bloquea la cuenta durante 5 minutos. Al acabar el bloqueo los intentos vuelven a cero, para que un único fallo posterior no la bloquee otra vez. No es permanente para que nadie pueda dejar bloqueado a otro usuario fallando su contraseña a propósito.
4. Si acierta, pone los intentos a cero y la sesión queda asociada a ese usuario y a su rol.

#### 2.5 Emisión de una receta

1. El médico rellena la receta en el CLI (paciente, medicamento, dosis, pauta y caducidad).
2. El cliente añade el ID (un UUID aleatorio), la fecha y el número de serie de su certificado, y la serializa en un JSON canónico.
3. El médico desbloquea su keystore con su frase de paso, firma la receta (`ECDSA-P256(SHA-256(receta))`) y envía {receta, firma, certificado} por el canal seguro.
4. El servidor comprueba:
    1. que el certificado está firmado por la CA y en vigor;
    2. que es el certificado asociado a la cuenta del médico de la sesión, y que el médico y el número de serie de la receta coinciden con él;
    3. que la firma es válida con la clave pública del certificado;
    4. que el ID no existe ya (evita reenviar la misma receta firmada para duplicarla);
    5. que el paciente existe y tiene rol paciente;
    6. que la fecha de emisión es la actual (con un margen de unos minutos) y que la caducidad es posterior.

    Si todo es correcto, guarda la receta cifrada con AES-256-GCM y lo registra en el log. Si algo falla, la rechaza y avisa al médico.

    Estas comprobaciones están dentro de `server.guardar_receta`, no en un método aparte: si el cliente tuviera que llamar primero a "comprobar" y luego a "guardar", un cliente modificado podría saltarse la comprobación.

#### 2.6 Consulta del historial

1. El cliente pide el historial y el servidor comprueba los permisos:
    - **Paciente:** solo el suyo. El servidor usa el usuario de la sesión, no un identificador enviado por el cliente.
    - **Médico:** el de cualquier paciente, indicando su nombre de usuario.
2. El servidor descifra los registros. Si el tag de AES-GCM falla, el registro se marca como corrupto.
3. Envía las recetas por el canal seguro.
4. El servidor registra la consulta en el log: quién la hace, de qué paciente y cuándo.

#### 2.7 Búsqueda y verificación (farmacéutico)

1. El farmacéutico ve el historial de un paciente, indicando su nombre de usuario.
2. El servidor le envía {receta, firma, certificado} de cada receta por el canal seguro.
3. El cliente del farmacéutico verifica cada receta por su cuenta, con el certificado de la CA que el cliente lee de `client/trust/` (lo exporta `ca.py init`):
    1. El certificado está firmado por la CA y estaba en vigor en la fecha de emisión de la receta.
    2. El número de serie y el médico de la receta coinciden con los del certificado.
    3. El paciente de la receta es el que se ha pedido.
    4. La firma es válida con la clave pública del certificado.
    5. La receta no ha caducado.
4. Si se cumplen todas las condiciones, muestra OK. Si alguna no se cumple, muestra ERROR con el motivo.
5. El resultado de la verificación se registra en el log del servidor.

## 3. Resumen de decisiones

|#|Tema|Decisión|
|---|---|---|
|1|Canal cliente-servidor|Protocolo propio: ECDHE P-256 firmado con ECDSA por el servidor + HKDF-SHA256 + AES-256-GCM con nonce por contador. Sin TLS. La conexión se simula en el mismo proceso, sin sockets (sección 2.1)|
|2|Contraseñas|Argon2id (t=3, m=64 MiB, p=4, sal de 16 bytes) + política de contraseñas (mín. 12 caracteres, mayúscula, minúscula y dígito) + bloqueo de 5 minutos tras 5 intentos|
|3|Alta de usuarios|Pacientes: registro libre desde el CLI. Médicos y farmacéuticos: solo el administrador. Médicos: además, certificado de la CA obligatorio|
|4|Segundo factor|No se implementa: solo contraseña|
|5|Firma digital|ECDSA P-256 + SHA-256 sobre JSON canónico|
|6|Vínculo clave–identidad|CA de médicos **separada del servidor** que emite certificados X.509|
|7|Verificación de recetas|**Doble:** el servidor al recibirlas y el farmacéutico al consultarlas|
|8|Cifrado en reposo|AES-256-GCM con una clave de datos (DEK) del servidor, envuelta con una KEK derivada (Argon2id + HKDF) de la contraseña maestra|
|9|Integridad del log|HMAC-SHA256 encadenado, con clave derivada por HKDF|
|10|Claves privadas|PKCS#8 cifrado con AES-256-GCM propio y KEK derivada con Argon2id|
|11|Base de datos|SQLite|
|12|Control de acceso|Siempre en el servidor, con la identidad de la sesión|
|13|Familia de algoritmos|Curva P-256 en todo el sistema (ECDHE y ECDSA)|
|14|Arquitectura|Tres CLIs, una por rol, y cada una carga el servidor en su proceso. Un método del servidor por acción, que recibe y devuelve bytes cifrados y hace dentro todas sus comprobaciones. El log se escribe dentro de una transacción (sección 8)|
|15|Validez de una receta|El certificado tiene que estar en vigor en la fecha de emisión, y el servidor solo acepta recetas con la fecha actual|
|16|Anclas de confianza|Clave pública del servidor y certificado de la CA en `client/trust/`, y certificado de la CA en `server/trust/`, copiados al instalar|

**Librerías:** se usa `cryptography` para AES-GCM, ECDSA, ECDH, HKDF, Argon2id y X.509. HMAC se implementa a mano sobre `hashlib` por su valor didáctico, y se valida contra el módulo `hmac` de la librería estándar.

---

## 4. Diseño criptográfico

#### 4.1 Contraseñas (autenticación)

- **Algoritmo:** Argon2id (incluido en `cryptography`). Parámetros orientativos: t=3 iteraciones, m=64 MiB, p=4, sal de 16 bytes. PBKDF2-HMAC-SHA256 queda solo como alternativa documentada si hubiera restricción de dependencias.
- **Decisión y por qué:** frente a PBKDF2, Argon2id es resistente a ataques con GPU/ASIC gracias a su coste en memoria (PBKDF2 no penaliza el hardware paralelo), y es el ganador de la Password Hashing Competition. El coste configurable permite ajustar los parámetros al hardware de la defensa: las funciones de `hashing.py` reciben t, m y p como parámetros, con los valores del diseño por defecto. Solo `tests/` pasa valores bajos (para que la batería no tarde minutos); ningún código de `server/`, `client/` ni `ca/` los cambia.
- **Sal:** aleatoria de 16 bytes por usuario, generada con `secrets.token_bytes`, almacenada junto al hash.
- **Justificación:** son funciones de derivación lentas y con coste configurable. Un atacante que obtenga la base de datos no puede probar contraseñas a gran velocidad. La sal evita ataques con tablas precalculadas y hace que dos usuarios con la misma contraseña tengan hashes distintos.
- **Comparación:** en tiempo constante, con el `verify` de Argon2id de `cryptography`, nunca con `==`, para evitar ataques de temporización.

#### 4.2 Historial médico (cifrado simétrico)

- **Algoritmo:** AES-256-GCM (cifrado autenticado con datos asociados, AEAD).
- **Clave: envelope encryption.** Una clave de datos (DEK) aleatoria de 256 bits del servidor, que cifra los registros de recetas. La DEK se almacena cifrada (envuelta) con una clave de cifrado de claves (KEK) derivada de la contraseña maestra del servidor (sección 4.7). El servidor guarda el conjunto (DEK cifrada, sal, IV, tag), nunca la DEK en claro.
    - **Por qué no una DEK por paciente derivada de su contraseña:** con una clave por paciente, el médico y el farmacéutico solo podrían acceder a las recetas mientras el paciente tuviera la sesión iniciada (no funcionaría si un familiar recoge la receta, en urgencias o si el médico receta después de la consulta), y si el paciente olvidase su contraseña perdería todo su historial. Además, el servidor ya ve la contraseña del paciente en el login y la receta en claro al verificarla, así que una KEK por paciente no protege frente a un servidor comprometido.
- **Por qué envelope y no cifrar directamente con una clave derivada de la contraseña:** cambiar la contraseña maestra solo exige desenvolver y volver a envolver la DEK (operación de un solo bloque), y el historial cifrado no se toca. Es el patrón estándar de la industria (LUKS, keystore, etc.).
- **IV/Nonce:** 96 bits aleatorios por cada cifrado. Nunca se repite con la misma clave, ya que reutilizar un nonce en GCM compromete la confidencialidad y la autenticidad.
- **Salida:** `ciphertext`, `iv` y `tag`. El tag de 128 bits es lo que detecta cualquier modificación. En la base de datos el tag se guarda pegado al final del `ciphertext` (sección 5).
- **Datos asociados (AAD):** `id_receta ‖ username_paciente`, en UTF-8. Así, un ciphertext válido de una receta o de un paciente no puede trasladarse a otro sin que falle la verificación.

#### 4.3 Recetas (firmas digitales)

- **Algoritmo:** ECDSA sobre la curva P-256 con SHA-256.
- **Qué se firma:** una representación canónica de la receta (JSON con claves ordenadas: paciente, médico, número de serie del certificado, medicamento, dosis, pauta, fecha de emisión, fecha de caducidad e ID). Firmar el hash del contenido canónico equivale a firmar el contenido completo, pero sin ambigüedades de serialización.
- **Formato canónico (decidido):** `json.dumps(receta, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')`. Claves ordenadas y separadores compactos garantizan que el mismo contenido produce siempre los mismos bytes y, por tanto, la misma firma; sin esta normalización, dos serializaciones del mismo objeto romperían la verificación.
- **Justificación:** claves más cortas que RSA para el mismo nivel de seguridad, firmas más pequeñas y generación de claves rápida. La verificación con la clave pública del médico demuestra autoría e integridad.
- **Certificado del médico:** la clave pública del médico va en un certificado emitido por la CA simulada (`ca/ca.py`), que se ejecuta en un equipo separado del servidor y la firma con su propia clave.

#### 4.4 Integridad de metadatos (HMAC)

- **Algoritmo:** HMAC-SHA256 (implementación propia sobre `hashlib`, según el RFC 2104: didáctica y difícil de hacer mal).
- **Uso:** protege el log de accesos y eventos frente a manipulaciones: modificar, borrar o insertar entradas. Las recetas no lo necesitan, porque ya las protege el tag de AES-GCM con su AAD (sección 4.2).
- **Clave (decidida): derivada, no un secreto adicional.** La clave HMAC se deriva del secreto maestro del servidor con HKDF-SHA256 usando `info="log-hmac"`. La separación de dominio en la derivación garantiza que sea distinta de cualquier otra clave del sistema aunque provenga del mismo secreto raíz. Reduce el número de secretos que custodiar y es defendible criptográficamente frente a "cada clave debe generarse aleatoria": la aleatoriedad está en el secreto raíz y la separación en HKDF.
- **Encadenamiento:** cada entrada de log incluye el HMAC de la anterior, para detectar también borrados e inserciones en medio del registro: `hmac_i = HMAC(clave, fecha ‖ usuario ‖ evento ‖ hmac_{i-1})`, con `hmac_0` = 32 bytes a cero para la primera entrada. El `id` de la fila no entra en el HMAC: el orden ya lo fija el encadenamiento, porque cada entrada depende de la anterior. Sus límites están en la sección 8.

#### 4.5 Intercambio de claves (canal seguro cliente-servidor)

- **Decisión:** protocolo propio con ECDH efímero firmado (se implementa; no se usa TLS; se descarta RSA-OAEP).
    1. El cliente genera un par efímero ECDH sobre P-256 y envía su clave pública `yA` y un nonce aleatorio `N_C` de 32 bytes.
    2. El servidor genera su par efímero `yB` y un nonce `N_S` de 32 bytes, y firma con su clave ECDSA a largo plazo `"DocVault-v1" ‖ yA ‖ yB ‖ N_C ‖ N_S`.
    3. El cliente verifica la firma con la clave pública del servidor, leída de `client/trust/`. Si falla, cierra la conexión.
    4. Ambos calculan el secreto compartido y derivan con HKDF-SHA256 (sal `N_C ‖ N_S`, `info="channel"`) una clave AES-256 y un IV para cada sentido (separación de dominio: una clave derivada nunca se reutiliza entre contextos).
    5. Cada mensaje se cifra con AES-256-GCM. Cada mensaje cifrado es `[8 B contador][ciphertext ‖ tag]`. Nonce: IV ⊕ contador del mensaje. AAD: `longitud (4 B) ‖ contador (8 B)`, donde la longitud es la del mensaje cifrado completo. El contador no se cifra, porque el receptor lo necesita antes de descifrar, pero al ir en la AAD queda protegido por el tag: si alguien cambia el contador o recorta el mensaje, el descifrado falla. El contenido (los datos de la acción) va dentro del JSON cifrado, protegido por el tag y oculto. Como `encrypt` de `symmetric.py` genera siempre un nonce aleatorio, el canal usa una segunda función de `symmetric.py` que recibe el nonce, y solo la llama `channel.py`. Va aparte, y no como parámetro opcional de `encrypt`, para que nadie pase un nonce fijo por descuido al cifrar la base de datos o un keystore (ahí sigue siendo aleatorio, sección 4.7).
- **Tamaño de `N_C` y `N_S`:** 32 bytes aleatorios cada uno, como los valores aleatorios de TLS. Con 256 bits la probabilidad de repetición es despreciable. Las claves públicas `yA` e `yB` se codifican siempre en 65 bytes (formato SEC1 sin comprimir de P-256). Como todas las piezas tienen tamaño fijo, la concatenación firmada `"DocVault-v1" ‖ yA ‖ yB ‖ N_C ‖ N_S` solo se puede leer de una manera. Las claves efímeras ya hacen distinta cada conexión; los nonces son un refuerzo que no depende de ello y además sirven de sal de HKDF.
- **Formato de los mensajes:** durante el handshake todavía no hay claves y los mensajes van sin cifrar, como bytes de tamaño fijo salvo la firma, que va al final:
    - `client_hello = yA (65 B) ‖ N_C (32 B)`, 97 bytes;
    - `server_hello = yB (65 B) ‖ N_S (32 B) ‖ firma (DER, unos 70-72 B)`.

    Después, todos llevan el formato cifrado del paso 5. Una vez descifrado, el contenido es un JSON con los datos de la acción. No hace falta un campo `tipo`, porque cada acción es un método distinto del servidor (sección 6). La conversión entre diccionario y bytes y el formato de las respuestas están en `common/protocol.py`.
- **Por qué no se cifra la receta para el paciente:** la receta viaja protegida por este canal y se guarda cifrada con la DEK. Cifrarla además solo para el paciente impediría que el servidor la verificara y que el farmacéutico la leyera.
- **Justificación:** las claves efímeras aportan secreto hacia adelante. La firma del servidor sobre los dos valores públicos evita el ataque de intermediario, y al incluir `yA` y `N_C` no se puede reutilizar en otra conexión. El contador hace imposible repetir un nonce y permite rechazar mensajes repetidos o reordenados (anti-replay). Frente a RSA-OAEP: una sola familia de curvas en todo el sistema (coherencia con las firmas), claves y mensajes más pequeños, y no introduce una segunda temática en la memoria.

#### 4.6 Arquitectura de confianza: quién cifra, quién verifica

**Decisión:** doble verificación. La firma se hace en el extremo (el médico, con una clave que nunca sale de su equipo). La verificación se hace **dos veces**: el servidor al recibir la receta, como filtro de entrada, y el farmacéutico al consultarla, de forma independiente y con el certificado del médico emitido por la CA. El servidor cifra los datos en reposo con la DEK envuelta y verifica también la integridad de su propio dominio.

Reparto de la verificación:

|Quién|Cuándo|Qué verifica|Con qué|
|---|---|---|---|
|Servidor|al recibir la receta|certificado de la CA y en vigor, que es el de la cuenta del médico, firma, ID nuevo, paciente y fecha de emisión actual (sección 2.5)|certificado de la CA de `server/trust/`|
|Servidor|al leer de la base de datos|tag AES-GCM de cada registro|DEK (sección 4.2)|
|Servidor|siempre que registra un evento|integridad del log con HMAC encadenado|clave HMAC derivada (sección 4.4)|
|Farmacéutico (cliente)|al consultar la receta|certificado en vigor en la fecha de emisión, que coincide con la receta, paciente, firma y caducidad (sección 2.7)|certificado de la CA de `client/trust/`|

El veredicto del farmacéutico se registra en el log encadenado: el servidor protege con HMAC el evento _(quién verificó, cuándo, resultado)_.

**Por qué verifican los dos:** la verificación solo vale lo que vale quien la hace. Si solo verificase el servidor, sería el árbitro de la validez: un atacante que lo controle no necesitaría falsificar ninguna firma, le bastaría con anunciar "verificado OK" sobre cualquier dato alterado. Por eso la verificación final la hace el farmacéutico, que es quien entrega el medicamento y está en un punto que el atacante no controla: aunque el servidor esté comprometido, no puede fabricar una firma de médico que pase la comprobación local. A la vez, la verificación del servidor impide que entren recetas inválidas en la base de datos y avisa al médico en el momento. En una frase para la defensa: _el servidor filtra; el farmacéutico garantiza_.

La cadena de HMAC tiene límites frente a un atacante con la clave del servidor (sección 8).

#### 4.7 Gestión de claves (punto crítico)

Para que las claves privadas estén protegidas:

- **Clave privada del médico (decisión 10):** se exporta a PKCS#8 y se cifra con nuestro propio módulo AES-256-GCM (no con `BestAvailableEncryption` de `cryptography`, que es opaco). La KEK de ese cifrado se deriva con Argon2id y una sal propia de una frase de paso elegida por el médico (se recomienda que sea distinta de su contraseña de login). Todo el proceso (KDF → cifrado → permisos) queda visible en `crypto_core` y es explicable en la defensa. Los pacientes no tienen claves privadas.
- **Clave privada de la CA:** mismo formato, cifrada con la frase de paso de la CA y guardada solo en el equipo de la CA, nunca en el servidor.
- **Uso en memoria:** al firmar, el médico introduce su frase de paso en la CLI. La clave se descifra solo en memoria, se usa para firmar y se descarta después. No se escribe en disco en claro.
- **Secreto maestro del servidor:** se deriva con Argon2id de una contraseña maestra que se introduce al arrancar el servidor, así que no está ni en el código ni en disco. La sal de esa derivación (16 bytes) se genera una vez en `server.py init` y se guarda en la tabla `claves_servidor`: no es secreta, pero tiene que ser la misma en cada arranque, porque si cambiara saldría otro secreto maestro y no se podría desenvolver la DEK. Sin la contraseña maestra, en disco no queda nada utilizable para quien lo robe. Es la raíz de las derivaciones HKDF:
    - `info="storage-kek"` → KEK que desenvuelve la DEK del historial (sección 4.2);
    - `info="log-hmac"` → clave HMAC de los logs (sección 4.4);
    - `info="keystore"` → descifra la clave privada de firma del servidor (sección 4.5), guardada en la fila `firma_servidor` de `claves_servidor` (sección 5).
- **Formato del keystore:** igual que en la base de datos, sal, nonce y `ciphertext ‖ tag` (sección 5).
- **Permisos de fichero:** los keystores se crean con permisos `600` (`os.chmod`). Limitación: en Windows `os.chmod` apenas aplica ACL reales; se documenta como limitación (los permisos efectivos dependen del sistema).
- **Nonces:** en el canal, IV ⊕ contador (nunca se repiten dentro de una conexión). En la base de datos y en los keystores, 96 bits aleatorios en cada operación, nunca reutilizados con la misma clave. El módulo `key_manager.py` centraliza esta generación para no dispersarla por el código.

---

## 5. Modelo de datos

```sql
usuarios        (id, username UNIQUE, rol, salt, hash_password, intentos, bloqueado_hasta)
certificados    (medico_id UNIQUE, colegiado UNIQUE, serie UNIQUE, cert_pem)
recetas         (id TEXT PRIMARY KEY, paciente_id, medico_id, nonce, cifrado, fecha)
log             (id, fecha, usuario, evento, hmac)
claves_servidor (nombre, sal, nonce, cifrado)   -- sal de la contraseña maestra, DEK envuelta y clave de firma del servidor
```

- **`recetas.cifrado`:** lo que se cifra con la DEK es un JSON `{receta, firma}`. La firma va al lado de la receta y no como un campo suyo: el médico firma los bytes canónicos de la receta, y si la firma se metiera dentro la receta ya no sería la que se firmó. Al cifrarlas juntas, el mismo tag protege a las dos. El certificado no se repite: se saca de `certificados` con `medico_id`.
- **Dónde va el tag de GCM:** `encrypt` devuelve `nonce`, `ciphertext` y `tag` por separado, pero en la base de datos el tag de 16 bytes se guarda pegado al final del cifrado: la columna `cifrado` contiene `ciphertext ‖ tag`. Al leer se separan los 16 últimos bytes y se pasan a `decrypt`. Es el formato estándar de AES-GCM (el que usa internamente `cryptography` y el de TLS), no cambia el esquema y es el mismo en `recetas`, `claves_servidor` y los keystores. La unión y la separación se hacen al guardar y al leer (`server/db.py`, `key_manager.py`), no en `symmetric.py`. Para la prueba negativa 3 basta con cambiar el último byte de `cifrado`.
- **`recetas.id`:** es el UUID que genera el cliente del médico (sección 2.5), por eso es `TEXT` y no un entero autoincremental.
- **`claves_servidor`:** tiene tres filas, todas creadas en `server.py init`:

    |nombre|sal|nonce|cifrado|
    |---|---|---|---|
    |`maestra`|sal de Argon2id de la contraseña maestra|-|-|
    |`dek`|-|nonce|DEK envuelta ‖ tag (KEK con `info="storage-kek"`)|
    |`firma_servidor`|-|nonce|clave privada PKCS#8 ‖ tag (clave con `info="keystore"`)|

    Al arrancar, si la contraseña maestra es incorrecta, desenvolver la DEK falla con `InvalidTag`: el servidor detecta la contraseña errónea sin guardar ningún hash de ella.

## 6. Organización del código

```
DocVault/
│
├── crypto_core/          # Módulos criptográficos puros (sin lógica de negocio)
│   ├── symmetric.py      # Cifrado y descifrado AES-256-GCM
│   ├── asymmetric.py     # ECDSA (firma/verificación), ECDH, generación de claves
│   ├── hashing.py        # HMAC-SHA256, KDF (Argon2id / HKDF)
│   ├── channel.py        # Handshake y mensajes del canal seguro
│   ├── certificates.py   # CSR, emisión y verificación de certificados X.509
│   └── key_manager.py    # Gestión de IVs, nonces y keystore cifrado
│
├── common/               # Código compartido por cliente y servidor que no es criptografía
│   ├── receta.py         # Campos de la receta, validación y JSON canónico
│   ├── protocol.py       # Diccionario <-> bytes y formato de las respuestas
│   └── validation.py     # Política de contraseñas y validación de entradas
│
├── server/               # Servidor local
│   ├── db.py             # SQLite (decisión 11)
│   ├── server.py         # class Server: init, arranque, handshake y un método por acción
│   ├── admin.py          # Alta de médicos (con certificado) y farmacéuticos
│   ├── trust/            # Certificado de la CA (fuera de git)
│   └── data/             # docvault.db, la base de datos SQLite (fuera de git)
│
├── ca/                   # Autoridad certificadora simulada (separada del servidor)
│   ├── ca.py
│   └── data/             # Keystore de la CA y su certificado (fuera de git)
│
├── client/               # Interfaz: una CLI por rol
│   ├── connection.py     # Handshake, envío cifrado (enviar) y login con el rol esperado
│   ├── doctor.py         # python -m client.doctor: alta de médico, crear receta, historial
│   ├── patient.py        # python -m client.patient: registro, mi historial
│   ├── pharmacist.py     # python -m client.pharmacist: historial y verificación local
│   ├── trust/            # Clave pública del servidor y certificado de la CA (fuera de git)
│   └── data/             # Keystore del médico, su CSR y su certificado (fuera de git)
│
├── tests/                # Pruebas unitarias y negativas (una por módulo de crypto_core)
│   ├── test_symmetric.py    # AES-GCM: roundtrip + mutaciones (ciphertext, tag, nonce, AAD, clave incorrecta)
│   ├── test_asymmetric.py   # ECDSA/ECDH: firma alterada, clave incorrecta
│   ├── test_hashing.py      # KDF / HMAC: sal distinta, log alterado, comparación en tiempo constante
│   ├── test_channel.py      # Handshake: servidor falso, replay, mensaje modificado
│   ├── test_certificates.py # Certificado autofirmado, de otra CA o caducado
│   ├── test_key_manager.py  # Frase de paso incorrecta en el keystore
│   └── test_integration.py  # Flujos completos y control de acceso
│
└── docs/                 # Memoria, diagramas, justificación de algoritmos
```

**Organización de los tests:** un archivo de tests por módulo de `crypto_core`, más `test_integration.py` para los flujos completos. Dentro de cada archivo, las pruebas positivas y negativas se separan en clases (`TestCifrado` / `TestIntegridad`). Convención para que `unittest discover` los encuentre: archivo `test_<modulo>.py`, método `test_<escenario>`.

**Regla de dependencias:** `crypto_core` no importa nada de `common`, `server`, `client` ni `ca`. `common` puede usar `crypto_core`, pero no importa nada de `server`, `client` ni `ca`. Las capas superiores dependen de las inferiores, nunca al revés. Esto permite probar la criptografía de forma aislada. `client/` importa la clase `Server` solo para cargarlo y llamar a sus métodos públicos (los de la tabla siguiente); nunca usa sus funciones internas ni su base de datos.

**Interfaz del servidor:** es lo único que ve el cliente. Salvo `load` y `handshake`, cada método recibe un mensaje cifrado y devuelve la respuesta cifrada. Dentro, descifra con anti-replay, comprueba el rol de la sesión, hace las comprobaciones de su acción y lo apunta en el log.

|Método|Quién lo llama|Qué hace dentro|
|---|---|---|
|`Server.load(db_path)`|Las tres CLIs al arrancar|Pide la contraseña maestra, desenvuelve la DEK y carga la clave de firma y la clave del log (sección 4.7)|
|`handshake(client_hello) -> server_hello`|Las tres CLIs|Par efímero, firma del transcript y canal del servidor (sección 4.5)|
|`registro(cifrado)`|Paciente|Política de contraseñas, usuario nuevo y Argon2id (sección 2.2)|
|`login(cifrado)` / `logout(cifrado)`|Las tres CLIs|Argon2id, bloqueo y sesión (sección 2.4). El login devuelve el rol|
|`guardar_receta(cifrado)`|Médico|Las seis comprobaciones de la sección 2.5, cifrado con la DEK y log|
|`historial(cifrado)`|Las tres CLIs|Permisos de la sección 2.6. Al farmacéutico le añade la firma y el certificado (sección 2.7)|
|`veredicto(cifrado)`|Farmacéutico|Registra el resultado de la verificación en el log|

**Por qué `common/`:** el JSON canónico se usa en tres sitios (el médico lo firma, el servidor lo verifica y el farmacéutico lo vuelve a verificar), y la política de contraseñas se comprueba en el cliente y en el servidor. Con una sola copia, lo que se firma es exactamente lo que se verifica y la regla es la misma en los dos lados. No puede ir en `client/` ni en `server/`, porque el otro lado tendría que importarlo de ahí, ni en `crypto_core/`, que debe ser criptografía pura.

**Por qué `client/trust/`:** las claves se generan en `init` y son distintas en cada instalación, así que no pueden ir escritas en el código. `server.py init` exporta la clave pública del servidor y `ca.py init` el certificado de la CA; los dos ficheros se copian a `client/trust/`, como el navegador trae los certificados de las CA raíz con la instalación. El certificado de la CA se copia también a `server/trust/`, para que el servidor y `admin.py` verifiquen los certificados de los médicos. Son públicos, pero su integridad importa (sección 8).

**Carpetas fuera de git:** las `trust/` y las `data/` están en `.gitignore`, para no subir nunca claves, keystores ni la base de datos al repositorio.

---

## 7. Pruebas negativas

|#|Escenario|Comportamiento esperado|
|---|---|---|
|1|Inicio de sesión con contraseña incorrecta|Error genérico, sin revelar si el usuario existe. Bloqueo tras 5 intentos fallidos.|
|2|Una receta con la dosis modificada después de firmarla (p. ej. por un servidor o una base de datos comprometidos)|El servidor o el cliente del farmacéutico detectan la firma inválida y la rechazan.|
|3|Modificación del tag AES-GCM del historial|Se lanza excepción de integridad (`InvalidTag`). No se devuelven datos.|
|4|Un usuario pide el historial de otro cambiando el ID en la petición|El servidor responde con denegación. La comprobación se hace en el servidor, no en el cliente.|
|5|Servidor falso en el handshake (firma con otra clave)|El cliente rechaza la firma y corta la conexión.|
|6|Certificado de médico autofirmado, de otra CA o caducado|`admin.py`, el servidor y el cliente del farmacéutico lo rechazan.|
|7|Entrada del log modificada o borrada en medio|La cadena de HMAC deja de cuadrar y se detecta la manipulación.|
|8|Mensaje del canal repetido, modificado o reflejado (se pasa dos veces el mismo cifrado a `server.guardar_receta`, o se cambia un byte)|El servidor lo rechaza antes de ejecutar la acción: `ReplayError` o `InvalidTag`.|

## 8. Limitaciones conocidas

- **Confidencialidad de la receta.** El servidor ve la receta en claro mientras la verifica. Está protegida en tránsito por el canal seguro (sección 4.5) y en reposo por la DEK envuelta (sección 4.2).
- **Integridad del log.** La cadena de HMAC detecta modificaciones, borrados e inserciones en medio del log, pero no que se borren las últimas entradas (lo que queda sigue siendo una cadena válida), ni que la reescriba entera un atacante con la clave HMAC. Los sistemas reales lo mitigan enviando el log a un custodio externo de solo escritura; DocVault no llega a ese punto.
- **Log en claro.** La tabla `log` no se cifra y sus eventos dicen quién consultó el historial de quién, lo cual es información sensible. Quien lea la base de datos lo ve; solo está protegida su integridad (HMAC), no su confidencialidad.
- **Simulación de la CA.** La CA se ejecuta en un equipo separado y su clave no está en el servidor, pero la comprobación de identidad del médico se da por hecha. Es válida para la práctica, pero no debe presentarse como infraestructura real en la memoria.
- **Memoria de la clave privada.** Python no permite borrar de forma fiable los bytes de memoria. Conviene documentarlo como limitación del lenguaje y no afirmar que la clave queda borrada de la RAM.
- **Verificación en el punto de uso.** La verificación final depende de que el cliente del farmacéutico la ejecute. Queda mitigado porque el servidor también verifica al recibir la receta, pero un servidor comprometido junto con un cliente que no verifique no se detectaría. Se declara como limitación del modelo de confianza local.
- **Revocación de certificados.** No se implementa: un certificado comprometido sigue siendo válido hasta que caduca.
- **Fecha de emisión.** Quien robe la clave de un médico podría firmar recetas con una fecha antigua, en la que el certificado aún era válido. El servidor las rechazaría al recibirlas, pero un servidor comprometido podría aceptarlas. Lo resolvería un sellado de tiempo de un tercero (TSA), que queda fuera del alcance.
- **Integridad de `client/trust/` y `server/trust/`.** La clave pública del servidor y el certificado de la CA son públicos y no van cifrados, pero quien pueda modificar esos ficheros puede hacerse pasar por el servidor o por la CA: en el cliente, suplantando al servidor o validando recetas falsas; en el servidor, haciendo que `admin.py` acepte médicos con certificados de una CA falsa. Se confía en que la instalación del cliente y del servidor no ha sido manipulada.
- **Permisos en Windows.** Los keystores se crean con permisos `600` (sección 4.7), pero en Windows `os.chmod` apenas aplica ACL reales: los permisos efectivos dependen del sistema.
- **Conexión simulada en el mismo proceso.** No hay red, y cliente y servidor comparten proceso (sección 2.1). El canal seguro se implementa y se ejecuta entero, pero en la práctica no protege frente a nadie: la DEK, las claves del servidor y la clave del médico descifrada están en la misma memoria. Por eso cada CLI pide la contraseña maestra al arrancar. En un despliegue real el servidor iría en otro equipo y solo cambiaría el transporte: los métodos del servidor ya reciben y devuelven bytes.
- **Tiempo de respuesta del login.** El mensaje de error es el mismo exista o no el usuario (sección 2.4), pero el tiempo no: con un usuario inexistente o bloqueado el servidor responde sin calcular Argon2id, unos 0,1 s antes que con una contraseña incorrecta. Midiendo las respuestas, un atacante podría saber qué usuarios existen. Se mitigaría ejecutando un `verify_password` de relleno en esos casos, para que todos tarden lo mismo; queda como mejora si hay tiempo.
- **Varias CLIs a la vez.** Cada CLI es un proceso con su propio servidor sobre la misma base de datos. SQLite serializa las escrituras, pero si dos procesos leyeran a la vez el último HMAC del log, los dos encadenarían con el mismo y la cadena se rompería. Por eso leer el último HMAC y escribir la entrada nueva se hace dentro de una misma transacción (`BEGIN IMMEDIATE`). `admin.py` usa la misma función, así que puede ejecutarse aunque haya CLIs abiertas.

---

## 9. Dependencias e instalación

El enunciado no prohíbe ninguna dependencia; su objetivo declarado es "aprender a utilizar librerías criptográficas". Se usa `cryptography` para los primitivos pesados (AES-GCM, ECDSA, ECDH, HKDF, Argon2id y X.509). HMAC se implementa a mano sobre `hashlib`, porque es sencillo, seguro de implementar sin error y didácticamente valioso. Todas las dependencias se declaran con versión en `requirements.txt` y en la memoria.

|Dependencia|Uso|
|---|---|
|Python 3.12 o superior|Lenguaje|
|`cryptography` (≥ 44.0, versión fijada en `requirements.txt`)|AES-GCM, ECDSA, ECDH, HKDF, Argon2id, X.509|
|`hashlib`, `hmac`, `secrets`, `sqlite3`|Librería estándar|

```bash
python -m venv venv
source venv/bin/activate              # Windows: venv\Scripts\activate
pip install -r requirements.txt
# Todo se ejecuta desde la raíz del proyecto
python -m ca.ca init                   # claves de la CA; exporta su certificado
python -m server.server init           # sal, DEK y claves del servidor; exporta su clave pública
# copiar el certificado de la CA y la clave pública del servidor a client/trust/
# copiar el certificado de la CA a server/trust/
python -m server.admin                 # alta de médicos y farmacéuticos
python -m client.patient               # CLI del paciente (pide la contraseña maestra)
python -m client.doctor                # CLI del médico
python -m client.pharmacist            # CLI del farmacéutico
python -m unittest discover tests      # pruebas
```

**Por qué `python -m` desde la raíz:** con `python server/server.py`, Python busca los imports en `server/` y no encuentra `crypto_core` ni `common`. Con `python -m server.server` lanzado desde la raíz, la raíz entra en la ruta de búsqueda y los imports `from crypto_core import ...` y `from common import ...` funcionan igual en todos los scripts y en los tests, sin tocar `sys.path`.

