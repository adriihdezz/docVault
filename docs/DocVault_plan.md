# DocVault: plan de proyecto

Es una app (CLI) en Python con arquitectura cliente-servidor. Los pacientes consultan su historial, formado por sus recetas. Los médicos emiten recetas firmadas digitalmente con su propia clave. Los farmacéuticos buscan las recetas de un paciente y verifican la firma por su cuenta. Toda la comunicación viaja por un canal seguro implementado en el proyecto (sin TLS) y los datos se guardan cifrados. Este documento recoge:

- Los usuarios y sus acciones
- Los flujos principales
- Las decisiones de diseño
- El diseño criptográfico
- El modelo de datos
- La organización del código
- Las pruebas
- El plan de trabajo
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
8. [[#8. Orden de trabajo|Orden de trabajo]]
9. [[#9. Limitaciones conocidas|Limitaciones conocidas]]
10. [[#10. Dependencias e instalación|Dependencias e instalación]]
11. [[#11. Checklist de entrega|Checklist de entrega]]
---

## 1. Usuarios y acciones

#### 1.1 Roles

|Rol|Cómo se da de alta|Acciones|
|---|---|---|
|**Paciente**|Se registra él mismo desde el CLI|Consultar su historial (sus recetas)|
|**Médico**|Obtiene su certificado de la CA y el administrador lo da de alta presentando ese certificado|Consultar el historial de cualquier paciente<br>Crear y firmar recetas<br>_(Si sobra tiempo)_ Ver solo el historial de sus pacientes asignados|
|**Farmacéutico**|Lo da de alta el administrador|Buscar las recetas de un paciente<br>Verificar la firma de una receta<br>_(Si sobra tiempo)_ Dispensar una receta|
|**Administrador**|Acceso local al servidor (`admin.py`)|Dar de alta médicos y farmacéuticos|
|**CA**|Equipo separado del servidor (`ca.py`)|Emitir certificados de médicos|

#### 1.2 Menús del CLI

|Pantalla|Opciones|
|---|---|
|**Inicio (sin sesión)**|Registrarse como paciente<br>Alta de médico<br>Iniciar sesión<br>Salir|
|**Paciente**|Ver mi historial<br>Cerrar sesión|
|**Médico**|Ver historial de un paciente<br>Crear y firmar receta<br>Cerrar sesión|
|**Farmacéutico**|Buscar recetas de un paciente<br>Verificar firma de una receta<br>_(Si sobra tiempo)_ Dispensar receta<br>Cerrar sesión|

#### 1.3 Control de acceso

Los permisos se comprueban siempre en el servidor, con la identidad de la sesión, nunca con datos que envía el cliente.

|Acción|Paciente|Médico|Farmacéutico|
|---|---|---|---|
|Ver su propio historial|Sí|-|-|
|Ver el historial de otro paciente|No|Sí|No|
|Crear una receta|No|Sí|No|
|Buscar recetas de un paciente|No|Sí|Sí|
|Verificar la firma de una receta|No|No|Sí|
|_(Si sobra tiempo)_ Dispensar una receta|No|No|Sí|

## 2. Flujos principales

#### 2.1 Conexión

1. El cliente abre un socket con el servidor.
2. Se ejecuta el handshake ECDHE P-256: cliente y servidor intercambian sus claves públicas efímeras (`yA`, `yB`) y un nonce cada uno.
3. El servidor firma con ECDSA P-256 (con su clave privada a largo plazo) los valores del handshake: `"DocVault-v1" ‖ yA ‖ yB ‖ N_C ‖ N_S`.
4. El cliente verifica esa firma ECDSA con la clave pública del servidor, que lleva incrustada. Si no es válida, cierra la conexión.
5. Ambos calculan el secreto compartido (ECDH) y derivan con HKDF las claves de sesión.
6. A partir de aquí, todos los mensajes van cifrados con AES-256-GCM.

#### 2.2 Registro de paciente

1. El paciente elige usuario y password en el CLI.
2. El cliente comprueba la política de passwords y la envía por el canal seguro.
3. El servidor comprueba que el usuario no existe, comprueba la política de passwords, genera una sal y guarda `Argon2id(password, sal)`.

#### 2.3 Registro de médicos y farmacéuticos

No se registran desde el CLI: los da de alta el administrador. Un médico no puede darse de alta sin un certificado válido emitido por la CA.
La verificación de identidad de médicos y farmacéuticos se realiza de forma presencial y queda fuera del alcance del software. El sistema confía en que el administrador y la CA la han realizado correctamente.

**<u>Farmacéuticos</u>**

1. El administrador comprueba la identidad del usuario fuera del sistema (DNI).
2. El administrador ejecuta `admin.py` e introduce el nombre de usuario, el rol `farmaceutico` y una password inicial que cumpla la política.
3. El servidor comprueba que el usuario no existe, genera una sal y guarda `Argon2id(password, sal)` con su rol. Es la misma función que en el registro de pacientes.
4. El administrador entrega las credenciales al usuario por un canal seguro (en persona).

**<u>Médicos</u>**

1. El médico ejecuta su cliente y, sin iniciar sesión, elige "Alta de médico".
2. Su cliente genera un par de claves ECDSA P-256. La clave privada se guarda en su keystore, cifrada con AES-256-GCM y una KEK derivada con Argon2id de una frase de paso elegida por el médico. La clave privada nunca sale de su equipo.
3. El cliente genera una CSR (solicitud de certificado) con su nombre, su número de colegiado y su clave pública, firmada con su clave privada, y la guarda en un fichero.
4. La CA, en un equipo separado del servidor, comprueba la identidad del médico fuera del sistema (DNI y número de colegiado) y ejecuta `ca.py` sobre la CSR:
    1. Verifica la firma de la CSR, lo que demuestra que el solicitante tiene la clave privada.
    2. Comprueba que el nombre y el número de colegiado coinciden con los documentos presentados.
    3. Emite un certificado firmado con la clave de la CA, válido durante 2 años.
5. El médico guarda una copia del certificado en su cliente (lo enviará con cada receta) y entrega otra al administrador. El certificado es público y no hace falta protegerlo.
6. El administrador ejecuta `admin.py` con el nombre de usuario, el rol `medico`, una password inicial y el certificado. **`admin.py` se niega a crear la cuenta** si:
    1. el certificado no está firmado por la CA (se comprueba con la clave pública de la CA);
    2. el certificado ha caducado o todavía no es válido;
    3. ya existe una cuenta asociada a ese certificado o a ese número de colegiado.
7. Si todo es correcto, el servidor guarda `Argon2id(password, sal)` con el rol `medico` y asocia a la cuenta el certificado y su número de serie.
8. El administrador entrega las credenciales al médico por un canal seguro (en persona).

#### 2.4 Inicio de sesión

1. El usuario introduce usuario y password, que viajan por el canal seguro.
2. El servidor recalcula Argon2id y compara.
3. Si falla, responde con un error genérico y suma un intento. Tras 5 intentos fallidos, bloquea la cuenta temporalmente.
4. Si acierta, la sesión queda asociada a ese usuario y a su rol.

#### 2.5 Emisión de una receta

1. El médico rellena la receta en el CLI (paciente, medicamento, dosis, pauta y caducidad).
2. El cliente añade el ID, la fecha y el número de serie de su certificado, y la serializa en un JSON canónico.
3. El médico desbloquea su keystore con su frase de paso, firma la receta (`ECDSA-P256(SHA-256(receta))`) y envía {receta, firma, certificado} por el canal seguro.
4. El servidor comprueba el certificado con la clave de la CA, que el certificado es el asociado a la cuenta del médico de la sesión, la firma, el ID y el paciente. Si todo es correcto, guarda la receta cifrada con AES-256-GCM y lo registra en el log. Si algo no es correcto, la rechaza y avisa al médico.

#### 2.6 Consulta del historial

1. El cliente pide el historial y el servidor comprueba los permisos:
    - **Paciente:** solo el suyo. El servidor usa el usuario de la sesión, no un identificador enviado por el cliente.
    - **Médico:** el de cualquier paciente, indicando su nombre de usuario.
2. El servidor descifra los registros. Si el tag de AES-GCM falla, el registro se marca como corrupto.
3. Envía las recetas por el canal seguro.

#### 2.7 Búsqueda y verificación (farmacéutico)

1. El farmacéutico busca las recetas de un paciente por usuario.
2. El servidor le envía {receta, firma, certificado} de cada receta por el canal seguro.
3. El cliente del farmacéutico verifica cada receta por su cuenta, con la clave pública de la CA incrustada en el cliente:
    1. El certificado está firmado por la CA y está en vigor.
    2. La firma es válida con la clave pública del certificado.
    3. La receta no ha caducado.
4. Si se cumplen todas las condiciones, muestra OK. Si alguna no se cumple, muestra ERROR con el motivo y no permite dispensarla.
5. El resultado de la verificación se registra en el log del servidor.

#### 2.8 Dispensación _(si sobra tiempo)_

1. Solo se permite si la verificación del farmacéutico es válida.
2. El servidor cambia el estado de la receta de `pendiente` a `dispensada` en una única operación atómica. Si ya estaba dispensada, rechaza la operación.

## 3. Resumen de decisiones

|#|Tema|Decisión|
|---|---|---|
|1|Canal cliente-servidor|Protocolo propio: ECDHE P-256 firmado con ECDSA por el servidor + HKDF-SHA256 + AES-256-GCM con nonce por contador. Sin TLS|
|2|Contraseñas|Argon2id (t=3, m=64 MiB, p=4, sal de 16 bytes) + política de contraseñas robustas + bloqueo tras 5 intentos|
|3|Alta de usuarios|Pacientes: registro libre desde el CLI. Médicos y farmacéuticos: solo el administrador. Médicos: además, certificado de la CA obligatorio|
|4|Segundo factor|Solo contraseña en la primera fase; TOTP si da tiempo|
|5|Firma digital|ECDSA P-256 + SHA-256 sobre JSON canónico|
|6|Vínculo clave–identidad|CA de médicos **separada del servidor** que emite certificados X.509|
|7|Verificación de recetas|**Doble:** el servidor al recibirlas y el farmacéutico al consultarlas|
|8|Cifrado en reposo|AES-256-GCM con una clave de datos (DEK) del servidor, envuelta con una KEK derivada de la contraseña maestra|
|9|Integridad del log|HMAC-SHA256 encadenado, con clave derivada por HKDF|
|10|Claves privadas|PKCS#8 cifrado con AES-256-GCM propio y KEK derivada con Argon2id|
|11|Base de datos|SQLite|
|12|Control de acceso|Siempre en el servidor, con la identidad de la sesión|
|13|Familia de algoritmos|Curva P-256 en todo el sistema (ECDHE y ECDSA)|

**Librerías:** se usa `cryptography` para AES-GCM, ECDSA, ECDH, HKDF, Argon2id y X.509. HMAC (y TOTP, si se añade) se implementa a mano sobre `hashlib` por su valor didáctico, y se valida contra el módulo `hmac` de la librería estándar.

---

## 4. Diseño criptográfico

#### 4.1 Contraseñas (autenticación)

- **Algoritmo:** Argon2id (incluido en `cryptography`). Parámetros orientativos: t=3 iteraciones, m=64 MiB, p=4, sal de 16 bytes. PBKDF2-HMAC-SHA256 queda solo como alternativa documentada si hubiera restricción de dependencias.
- **Decisión y por qué:** frente a PBKDF2, Argon2id es resistente a ataques con GPU/ASIC gracias a su coste en memoria (PBKDF2 no penaliza el hardware paralelo), y es el ganador de la Password Hashing Competition. El coste configurable permite ajustar los parámetros al hardware de la defensa.
- **Sal:** aleatoria de 16 bytes por usuario, generada con `secrets.token_bytes`, almacenada junto al hash.
- **Justificación:** son funciones de derivación lentas y con coste configurable. Un atacante que obtenga la base de datos no puede probar contraseñas a gran velocidad. La sal evita ataques con tablas precalculadas y hace que dos usuarios con la misma contraseña tengan hashes distintos.
- **Comparación:** `hmac.compare_digest`, nunca `==`, para evitar ataques de temporización.

#### 4.2 Historial médico (cifrado simétrico) **(pendiente de decidir)**

- **Algoritmo:** AES-256-GCM (cifrado autenticado con datos asociados, AEAD).
- **Clave: envelope encryption.** Una clave de datos (DEK) aleatoria de 256 bits del servidor, que cifra los registros de recetas. La DEK se almacena cifrada (envuelta) con una clave de cifrado de claves (KEK) derivada de la contraseña maestra del servidor (sección 4.7). El servidor guarda el conjunto (DEK cifrada, sal, IV, tag), nunca la DEK en claro.
    - **Por qué no una DEK por paciente derivada de su contraseña:** con una clave por paciente, el médico y el farmacéutico solo podrían acceder a las recetas mientras el paciente tuviera la sesión iniciada (no funcionaría si un familiar recoge la receta, en urgencias o si el médico receta después de la consulta), y si el paciente olvidase su contraseña perdería todo su historial. Además, el servidor ya ve la contraseña del paciente en el login y la receta en claro al verificarla, así que una KEK por paciente no protege frente a un servidor comprometido.
- **Por qué envelope y no cifrar directamente con una clave derivada de la contraseña:** cambiar la contraseña maestra solo exige desenvolver y volver a envolver la DEK (operación de un solo bloque), y el historial cifrado no se toca. Es el patrón estándar de la industria (LUKS, keystore, etc.).
- **IV/Nonce:** 96 bits aleatorios por cada cifrado. Nunca se repite con la misma clave, ya que reutilizar un nonce en GCM compromete la confidencialidad y la autenticidad.
- **Salida:** `ciphertext`, `iv` y `tag`. El tag de 128 bits es lo que detecta cualquier modificación.
- **Datos asociados (AAD):** el ID de la receta y el ID del paciente. Así, un ciphertext válido de una receta o de un paciente no puede trasladarse a otro sin que falle la verificación.

#### 4.3 Recetas (firmas digitales)

- **Algoritmo:** ECDSA sobre la curva P-256 con SHA-256.
- **Qué se firma:** una representación canónica de la receta (JSON con claves ordenadas: paciente, médico, número de serie del certificado, medicamento, dosis, pauta, fecha de emisión, fecha de caducidad e ID). Firmar el hash del contenido canónico equivale a firmar el contenido completo, pero sin ambigüedades de serialización.
- **Formato canónico (decidido):** `json.dumps(receta, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')`. Claves ordenadas y separadores compactos garantizan que el mismo contenido produce siempre los mismos bytes y, por tanto, la misma firma; sin esta normalización, dos serializaciones del mismo objeto romperían la verificación.
- **Justificación:** claves más cortas que RSA para el mismo nivel de seguridad, firmas más pequeñas y generación de claves rápida. La verificación con la clave pública del médico demuestra autoría e integridad.
- **Certificado del médico:** la clave pública del médico va en un certificado emitido por la CA simulada (`ca/ca.py`), que se ejecuta en un equipo separado del servidor y la firma con su propia clave.

#### 4.4 Integridad de metadatos (HMAC)

- **Algoritmo:** HMAC-SHA256 (implementación propia sobre `hashlib`, según el RFC 2104: didáctica y difícil de hacer mal).
- **Uso:** protege los logs de acceso y los identificadores de recetas frente a manipulaciones.
- **Clave (decidida): derivada, no un secreto adicional.** La clave HMAC se deriva del secreto maestro del servidor con HKDF-SHA256 usando `info="log-hmac"`. La separación de dominio en la derivación garantiza que sea distinta de cualquier otra clave del sistema aunque provenga del mismo secreto raíz. Reduce el número de secretos que custodiar y es defendible criptográficamente frente a "cada clave debe generarse aleatoria": la aleatoriedad está en el secreto raíz y la separación en HKDF.
- **Encadenamiento:** cada entrada de log incluye el HMAC de la anterior, para detectar también borrados e inserciones en medio del registro.

#### 4.5 Intercambio de claves (canal seguro cliente-servidor)

- **Decisión:** protocolo propio con ECDH efímero firmado (se implementa; no se usa TLS; se descarta RSA-OAEP).
    1. El cliente genera un par efímero ECDH sobre P-256 y envía su clave pública `yA` y un nonce aleatorio `N_C`.
    2. El servidor genera su par efímero `yB` y un nonce `N_S`, y firma con su clave ECDSA a largo plazo `"DocVault-v1" ‖ yA ‖ yB ‖ N_C ‖ N_S`.
    3. El cliente verifica la firma con la clave pública del servidor, que lleva incrustada. Si falla, cierra la conexión.
    4. Ambos calculan el secreto compartido y derivan con HKDF-SHA256 (sal `N_C ‖ N_S`, `info="channel"`) una clave AES-256 y un IV para cada sentido (separación de dominio: una clave derivada nunca se reutiliza entre contextos).
    5. Cada mensaje se cifra con AES-256-GCM. Nonce: IV ⊕ contador del mensaje. AAD: tipo, contador y longitud.
- **Por qué no se cifra la receta para el paciente:** la receta viaja protegida por este canal y se guarda cifrada con la DEK. Cifrarla además solo para el paciente impediría que el servidor la verificara y que el farmacéutico la leyera.
- **Justificación:** las claves efímeras aportan secreto hacia adelante. La firma del servidor sobre los dos valores públicos evita el ataque de intermediario, y al incluir `yA` y `N_C` no se puede reutilizar en otra conexión. El contador hace imposible repetir un nonce y permite rechazar mensajes repetidos o reordenados (anti-replay). Frente a RSA-OAEP: una sola familia de curvas en todo el sistema (coherencia con las firmas), claves y mensajes más pequeños, y no introduce una segunda temática en la memoria.

#### 4.6 Arquitectura de confianza: quién cifra, quién verifica

**Decisión:** doble verificación. La firma se hace en el extremo (el médico, con una clave que nunca sale de su equipo). La verificación se hace **dos veces**: el servidor al recibir la receta, como filtro de entrada, y el farmacéutico al consultarla, de forma independiente y con el certificado del médico emitido por la CA. El servidor cifra los datos en reposo con la DEK envuelta y verifica también la integridad de su propio dominio.

Reparto de la verificación:

|Quién|Cuándo|Qué verifica|Con qué|
|---|---|---|---|
|Servidor|al recibir la receta|certificado de la CA, que el certificado es el de la cuenta del médico, firma, ID y paciente|clave pública de la CA|
|Servidor|al leer de la base de datos|tag AES-GCM de cada registro|DEK (sección 4.2)|
|Servidor|siempre que registra un evento|integridad de sus metadatos: HMAC de logs, IDs encadenados|clave HMAC derivada (sección 4.4)|
|Farmacéutico (cliente)|al consultar la receta|certificado, firma del médico y caducidad, de forma independiente|clave pública de la CA incrustada en el cliente|

El veredicto del farmacéutico se registra en el log encadenado: el servidor protege con HMAC el evento _(quién verificó, cuándo, resultado)_.

**Por qué verifican los dos:** la verificación solo vale lo que vale quien la hace. Si solo verificase el servidor, sería el árbitro de la validez: un atacante que lo controle no necesitaría falsificar ninguna firma, le bastaría con anunciar "verificado OK" sobre cualquier dato alterado. Por eso la verificación final la hace el farmacéutico, que es quien entrega el medicamento y está en un punto que el atacante no controla: aunque el servidor esté comprometido, no puede fabricar una firma de médico que pase la comprobación local. A la vez, la verificación del servidor impide que entren recetas inválidas en la base de datos y avisa al médico en el momento. En una frase para la defensa: _el servidor filtra; el farmacéutico garantiza_.

**Limitación conocida (documentar en la memoria, sección 9):** la cadena de HMAC de logs detecta manipulaciones parciales (borrados e inserciones), pero no una reescritura _completa_ por un atacante que haya robado la clave HMAC del servidor: podría recalcular toda la cadena. Los sistemas reales lo mitigan enviando el log a un custodio externo (append-only, off-site); DocVault no llega a ese punto y se declara como limitación del modelo de confianza local.

#### 4.7 Gestión de claves (punto crítico)

Para que las claves privadas estén protegidas:

- **Clave privada del médico (decisión 10):** se exporta a PKCS#8 y se cifra con nuestro propio módulo AES-256-GCM (no con `BestAvailableEncryption` de `cryptography`, que es opaco). La KEK de ese cifrado se deriva con Argon2id y una sal propia de una frase de paso elegida por el médico (se recomienda que sea distinta de su contraseña de login). Todo el proceso (KDF → cifrado → permisos) queda visible en `crypto_core` y es explicable en la defensa. Los pacientes no tienen claves privadas.
- **Clave privada de la CA:** mismo formato, cifrada con la frase de paso de la CA y guardada solo en el equipo de la CA, nunca en el servidor.
- **Uso en memoria:** al firmar, el médico introduce su frase de paso en la CLI. La clave se descifra solo en memoria, se usa para firmar y se descarta después. No se escribe en disco en claro.
- **Secreto maestro del servidor:** se deriva con Argon2id de una contraseña maestra que se introduce al arrancar el servidor, así que no está ni en el código ni en disco. Es la raíz de las derivaciones HKDF:
    - `info="storage-kek"` → KEK que desenvuelve la DEK del historial (sección 4.2);
    - `info="log-hmac"` → clave HMAC de los logs (sección 4.4);
    - `info="keystore"` → descifra la clave privada de firma del servidor (sección 4.5).
- **Permisos de fichero:** los keystores se crean con permisos `600` (`os.chmod`). Limitación: en Windows `os.chmod` apenas aplica ACL reales; se documenta como limitación (los permisos efectivos dependen del sistema).
- **Nonces:** en el canal, IV ⊕ contador (nunca se repiten dentro de una conexión). En la base de datos y en los keystores, 96 bits aleatorios en cada operación, nunca reutilizados con la misma clave. El módulo `key_manager.py` centraliza esta generación para no dispersarla por el código.

---

## 5. Modelo de datos

```sql
usuarios        (id, username UNIQUE, rol, salt, hash_password, intentos, bloqueado_hasta)
certificados    (medico_id UNIQUE, colegiado UNIQUE, serie UNIQUE, cert_pem)
recetas         (id, paciente_id, medico_id, nonce, cifrado, estado, fecha)
log             (id, fecha, usuario, evento, hmac)
claves_servidor (nombre, sal, nonce, cifrado)   -- DEK envuelta
```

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
├── server/               # Servidor local
│   ├── db.py             # SQLite (decisión 11)
│   ├── server.py         # Sockets, escucha de peticiones
│   └── admin.py          # Alta de médicos (con certificado) y farmacéuticos
│
├── ca/                   # Autoridad certificadora simulada (separada del servidor)
│   └── ca.py
│
├── client/               # Interfaz CLI
│   ├── main.py           # Inicio, registro de paciente, alta de médico, login
│   ├── doctor.py
│   ├── patient.py
│   └── pharmacist.py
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

**Organización de los tests:** un archivo de tests por módulo de `crypto_core` (`test_symmetric.py`, `test_asymmetric.py`, etc.), más `test_integration.py` para los flujos completos, en vez de la agrupación temática positiva/negativa original (`test_crypto.py` + `test_tampering.py`). Motivo: cuando un módulo se rompe, el archivo de pruebas que hay que mirar tiene el mismo nombre y vive a la misma distancia. La separación positivo/negativo se mantiene dentro de cada archivo mediante clases (`TestCifrado` / `TestIntegridad`). Convención de nombres para que `unittest discover` los encuentre: archivo `test_<modulo>.py`, método `test_<escenario>`.

**Regla de dependencias:** `crypto_core` no importa nada de `server`, `client` ni `ca`. Las capas superiores dependen de `crypto_core`, nunca al revés. Esto permite probar la criptografía de forma aislada.

---

## 7. Pruebas negativas

|#|Escenario|Comportamiento esperado|
|---|---|---|
|1|Inicio de sesión con contraseña incorrecta|Error genérico, sin revelar si el usuario existe. Bloqueo tras 5 intentos fallidos.|
|2|Atacante modifica la dosis de una receta interceptada|La verificación ECDSA falla y la receta se rechaza.|
|3|Modificación del tag AES-GCM del historial|Se lanza excepción de integridad (`InvalidTag`). No se devuelven datos.|
|4|Reutilización de un token OTP ya usado (replay)|El servidor rechaza el token porque ya está marcado como consumido. **Prueba condicional: solo si se implementa TOTP.**|
|5|Un usuario pide el historial de otro cambiando el ID en la petición|El servidor responde con denegación. La comprobación se hace en el servidor, no en el cliente.|

Ya iremos metiendo escenarios.

## 8. Orden de trabajo

El primer código a escribir es `crypto_core`, no el servidor ni la interfaz.

1. **Cifrado AES-GCM.** Función que cifra y devuelve `ciphertext`, `iv` y `tag`. Función que descifra y lanza excepción si la verificación falla. Usar la librería `cryptography` (la excepción es `InvalidTag`).
2. **Prueba de integridad básica.** Un script con `if __name__ == '__main__':` que cifra, descifra y después cambia un solo bit del ciphertext. El código debe lanzar error y no devolver datos basura. No seguir avanzando hasta que esto funcione.
3. **ECDSA.** Generación de claves P-256, firma de la receta canónica, verificación. Prueba negativa: cambiar una dosis y comprobar que la verificación falla.
4. **Hashing de contraseñas y KDF.** Argon2id con sal aleatoria y comparación en tiempo constante. HKDF para las derivaciones (KEK de la DEK, clave HMAC, clave del canal).
5. **HMAC y logs encadenados.** Implementación propia según el RFC 2104.
6. **Keystore.** PKCS#8 cifrado con AES-256-GCM propio y KEK derivada de la frase de paso (sección 4.7).
7. **Certificados y CA.** CSR del médico, emisión con `ca/ca.py` y verificación de certificados.
8. **Canal seguro.** Handshake ECDH firmado y mensajes AES-GCM con contador.
9. **Servidor y base de datos.** SQLite. Autenticación con contraseña (Argon2id + login bloqueado tras 5 intentos, error genérico), `admin.py` y control de acceso en el servidor.
10. **Clientes CLI.** Médico, paciente y farmacéutico.
11. **Pruebas negativas completas** y redacción de la memoria.

---

## 9. Limitaciones conocidas

- **Autoridad de la comprobación de acceso.** La prueba 5 solo es válida si la verificación de propiedad está en el servidor. Si el cliente decide qué historial pedir, la seguridad es nula.
- **Replay de OTP.** Un token marcado como usado necesita estado persistente en el servidor. Si el servidor se reinicia y pierde ese estado, el replay vuelve a ser posible. Conviene guardar el registro de tokens consumidos en la base de datos.
- **Confidencialidad de la receta.** El servidor ve la receta en claro mientras la verifica. Está protegida en tránsito por el canal seguro (sección 4.5) y en reposo por la DEK envuelta (sección 4.2).
- **Clave HMAC.** RESUELTO: derivada del secreto maestro con HKDF y `info="log-hmac"` (sección 4.4), lo que cumple la separación sin multiplicar secretos.
- **Simulación de la CA.** La CA se ejecuta en un equipo separado y su clave no está en el servidor, pero la comprobación de identidad del médico se da por hecha. Es válida para la práctica, pero no debe presentarse como infraestructura real en la memoria.
- **Memoria de la clave privada.** Python no permite borrar de forma fiable los bytes de memoria. Conviene documentarlo como limitación del lenguaje y no afirmar que la clave queda borrada de la RAM.
- **Verificación en el punto de uso.** La verificación final depende de que el cliente del farmacéutico la ejecute. Queda mitigado porque el servidor también verifica al recibir la receta, pero un servidor comprometido junto con un cliente que no verifique no se detectaría. Se declara como limitación del modelo de confianza local.
- **Revocación de certificados.** Si no se implementa, un certificado comprometido sigue siendo válido hasta que caduca.

---

## 10. Dependencias e instalación

El enunciado no prohíbe ninguna dependencia; su objetivo declarado es "aprender a utilizar librerías criptográficas". Se usa `cryptography` para los primitivos pesados (AES-GCM, ECDSA, ECDH, HKDF, Argon2id y X.509). HMAC y, si se añade, TOTP se implementan a mano sobre `hashlib`, porque son sencillos, seguros de implementar sin error y didácticamente valiosos. Todas las dependencias se declaran con versión en `requirements.txt` y en la memoria.

|Dependencia|Uso|
|---|---|
|Python 3.12 o superior|Lenguaje|
|`cryptography` (versión fijada)|AES-GCM, ECDSA, ECDH, HKDF, Argon2id, X.509|
|`hashlib`, `hmac`, `secrets`, `sqlite3`|Librería estándar|

```bash
python -m venv venv
source venv/bin/activate              # Windows: venv\Scripts\activate
pip install -r requirements.txt
python ca/ca.py init                   # claves de la CA
python server/server.py                # terminal 1 (pide la contraseña maestra)
python client/main.py                  # terminal 2
python -m unittest discover tests      # pruebas
```

---

## 11. Checklist de entrega

- [ ] Justificación de cada algoritmo en la memoria (sección 4).
- [ ] Diagrama de la arquitectura cliente-servidor y de la CA.
- [ ] Diagrama del flujo de la receta: firma, verificación en el servidor, almacenamiento cifrado y verificación en el farmacéutico.
- [ ] Diagrama del handshake del canal seguro.
- [ ] Explicación del keystore y del uso de la contraseña maestra.
- [ ] Las pruebas negativas del enunciado, ejecutables y con resultado documentado (la 4, OTP, solo si se implementa TOTP).
- [ ] Sección de limitaciones conocidas (sección 9).
- [ ] Librerías con versión y pasos de instalación desde un entorno limpio (sección 10).

---