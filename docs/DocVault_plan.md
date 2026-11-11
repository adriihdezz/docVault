# DocVault: plan de proyecto

Sistema de gestión de historiales médicos y recetas electrónicas con criptografía aplicada. Este documento recoge las decisiones de diseño, la estructura del código, la gestión de claves, el orden de trabajo y las pruebas negativas.

---

## 0. Resumen de decisiones

| # | Decisión | Estado | Resolución |
|---|----------|--------|------------|
| 1 | Origen de la clave del historial | Decidida | Envelope encryption: DEK aleatoria de 256 bits, almacenada cifrada con una KEK derivada de la contraseña del paciente (Argon2id) |
| 2 | Confidencialidad de la receta | Decidida | Firmar y cifrar: esquema híbrido ECDH + HKDF + AES-256-GCM (sección 1.5) |
| 3 | Hashing de contraseñas | Decidida | Argon2id (`argon2-cffi`) como KDF principal |
| 4 | Segundo factor (OTP/TOTP) | Pendiente | Autenticación solo con contraseña en primera fase; TOTP (RFC 6238) como extensión futura si da tiempo |
| 5 | Firma digital | Decidida | ECDSA P-256 + SHA-256 sobre JSON canónico (`sort_keys`, separadores compactos, UTF-8) |
| 6 | Esquema híbrido | Decidida | ECDH efímero P-256 + HKDF-SHA256; se descarta RSA-OAEP |
| 7 | Clave HMAC de logs | Decidida | Derivada del secreto maestro del servidor con HKDF (`info="log-hmac"`), no un secreto adicional |
| 8 | Almacenamiento de claves privadas | Decidida | PKCS#8 cifrado con AES-256-GCM propio + KEK derivada de la contraseña maestra con Argon2id |
| 9 | Base de datos | Decidida | SQLite (stdlib `sqlite3`) |
| 10 | Control de acceso | Decidida | Verificación de identidad y propiedad en el servidor, nunca en el cliente |
| 11 | Quién cifra y quién verifica | Decidida | E2E: cifrado y firma en los extremos; verificación de recetas en el punto de uso (paciente y farmacéutico, con certificados de la CA). El servidor es almacén ciego: solo verifica la integridad de su propio dominio (HMAC de logs y metadatos) |

Sobre las librerías: el enunciado (`PRACTICA_FINAL.md`) no prohíbe ninguna dependencia; su objetivo declarado es "aprender a utilizar librerías criptográficas". Se usa `cryptography` para los primitivos pesados (AES-GCM, ECDSA, ECDH). HMAC y, si se añade, TOTP se implementan a mano sobre `hashlib`, porque son sencillos, seguros de implementar sin error y didácticamente valiosos. Todas las dependencias se declaran con versión en la memoria.

---

## 1. Decisiones criptográficas

Cada algoritmo se elige para cubrir un requisito concreto. Estas justificaciones son las que deben ir en la memoria.

### 1.1 Contraseñas (autenticación)

- **Algoritmo:** Argon2id (`argon2-cffi`). Parámetros orientativos: t=3 iteraciones, m=64 MiB, p=4, sal de 16 bytes. PBKDF2-HMAC-SHA256 queda solo como alternativa documentada si hubiera restricción de dependencias.
- **Decisión y por qué:** frente a PBKDF2, Argon2id es resistente a ataques con GPU/ASIC gracias a su coste en memoria (PBKDF2 no penaliza hardware paralelo), y es el ganador de la Password Hashing Competition. El coste configurable permite ajustar los parámetros al hardware de la defensa.
- **Sal:** aleatoria de 16 bytes por usuario, generada con `secrets.token_bytes`, almacenada junto al hash.
- **Justificación:** son funciones de derivación lentas y con coste configurable. Un atacante que obtenga la base de datos no puede probar contraseñas a gran velocidad. La sal evita ataques con tablas precalculadas y hace que dos usuarios con la misma contraseña tengan hashes distintos.
- **Comparación:** `hmac.compare_digest`, nunca `==`, para evitar ataques de temporización.

### 1.2 Historial médico (cifrado simétrico)

- **Algoritmo:** AES-256-GCM (cifrado autenticado con datos asociados, AEAD).
- **Clave (decidida): envelope encryption.** Una clave de datos (DEK) aleatoria de 256 bits por paciente. La DEK se almacena cifrada (envuelta) con una clave de cifrado de claves (KEK) derivada de la contraseña del paciente con Argon2id y una sal propia. El servidor guarda el par (DEK cifrada, sal, IV, tag), nunca la DEK en claro.
  - **Por qué frente a las dos opciones originales:** derivar la clave del historial directamente de la contraseña obliga a re-cifrar todo el historial al cambiar la contraseña; guardar la DEK cifrada con la clave maestra del servidor convierte al servidor en punto único de fallo para la confidencialidad. Con envelope, cambiar la contraseña solo exige des-envolver y re-envolver la DEK (operación de un solo bloque), y el historial cifrado no se toca. Es el patrón estándar de la industria (LUKS, keystore, etc.).
- **IV/Nonce:** 96 bits aleatorios por cada cifrado. Nunca se repite con la misma clave, ya que reutilizar un nonce en GCM compromete la confidencialidad y la autenticidad.
- **Salida:** `ciphertext`, `iv` y `tag`. El tag de 128 bits es lo que detecta cualquier modificación.
- **Datos asociados (AAD):** el ID del paciente y la versión del registro. Así, un ciphertext válido de un paciente no puede trasladarse a otro sin que falle la verificación.

### 1.3 Recetas (firmas digitales)

- **Algoritmo:** ECDSA sobre la curva P-256 con SHA-256.
- **Qué se firma:** una representación canónica de la receta (JSON con claves ordenadas: paciente, médico, medicamento, dosis, fecha, ID). Firmar el hash del contenido canónico equivale a firmar el contenido completo, pero sin ambigüedades de serialización.
- **Formato canónico (decidido):** `json.dumps(receta, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')`. Claves ordenadas y separadores compactos garantizan que el mismo contenido produce siempre los mismos bytes y por tanto la misma firma; sin esta normalización, dos serializaciones del mismo objeto romperían la verificación.
- **Justificación:** claves más cortas que RSA para el mismo nivel de seguridad, firmas más pequeñas y generación de claves rápida. La verificación con la clave pública del médico demuestra autoría e integridad.
- **Certificado del médico:** la clave pública del médico va en un certificado emitido por la CA simulada (`server/ca.py`), que la firma con su propia clave.

### 1.4 Integridad de metadatos (HMAC)

- **Algoritmo:** HMAC-SHA256 (implementación propia sobre `hashlib`, según RFC 2104: didáctica y difícil de hacer mal).
- **Uso:** protege los logs de acceso y los identificadores de recetas frente a manipulaciones.
- **Clave (decidida): derivada, no un secreto adicional.** La clave HMAC se deriva del secreto maestro del servidor con HKDF-SHA256 usando `info="log-hmac"`. La separación de dominio en la derivación garantiza que sea distinta de cualquier otra clave del sistema aunque provenga del mismo secreto raíz. Reduce el número de secretos que custodiar y es defendible criptográficamente frente a "cada clave debe generarse aleatoria": la aleatoriedad está en el secreto raíz, la separación en HKDF.
- **Encadenamiento:** cada entrada de log incluye el HMAC de la anterior, para detectar también borrados e inserciones en medio del registro.

### 1.5 Intercambio de claves (receta para el paciente)

- **Decisión: cifrado híbrido con ECDH (se implementa; se descarta RSA-OAEP).**
  1. El médico genera un par efímero ECDH sobre P-256.
  2. Calcula el secreto compartido con la clave pública ECDH del paciente (estática, obtenida vía la CA; no hay handshake previo, el cifrado es unilateral hacia el destinatario).
  3. Deriva una clave AES con HKDF-SHA256 a partir del secreto compartido, con `info="recipe-encryption"` (separación de dominio: una clave derivada nunca se reutiliza entre contextos).
  4. Cifra la receta con AES-256-GCM. AAD: ID de receta + ID de paciente.
  5. Envía la clave pública efímera, el nonce, el ciphertext y el tag.
- **Orden firma-cifrado (decidido): firmar y luego cifrar.** El médico firma primero el JSON canónico y el ciphertext del híbrido incluye la firma dentro del payload cifrado. Así la receta es confidencial frente al servidor (resuelve la observación de la sección 6) y quien descifra obtiene la firma verificable. El farmacéutico verifica la firma con el certificado del médico presentándole el contenido ya descifrado.
- **Justificación:** el paciente descifra con su clave privada ECDH. La clave efímera aporta secreto hacia delante. Frente a RSA-OAEP: una sola familia de curvas en todo el sistema (coherencia con las firmas), claves y textos más pequeños, y no introduce una segunda librería/temática en la memoria.

### 1.6 Arquitectura de confianza: quién cifra, quién verifica (decisión 11)

**Decisión:** cifrado extremo a extremo. Cifrado y firma ocurren en los extremos (médico/paciente) con claves que nunca salen de ellos. La verificación de las recetas se hace en el **punto de uso** — el paciente al recibirla y el farmacéutico al dispensarla, ambos con el certificado del médico emitido por la CA. El servidor es un **almacén ciego**: almacena ciphertexts, nonces, tags y claves públicas, y solo verifica la integridad de su propio dominio (HMAC de logs y metadatos, sección 1.4). Nunca verifica firmas de recetas porque arquitectónicamente no puede verlas: la firma viaja dentro del payload cifrado (sección 1.5).

Reparto de la verificación:

| Quién | Cuándo | Qué verifica | Con qué |
|---|---|---|---|
| Paciente (cliente) | al recibir/descifrar la receta | firma del médico, automática y con log | certificado del médico (vía CA) |
| Farmacéutico (cliente) | al dispensar | firma del médico, mismo código | certificado del médico (vía CA) |
| Servidor | siempre que toca datos de recetas | solo integridad de sus metadatos: HMAC de logs, IDs encadenados | clave HMAC derivada (sección 1.4) |
| Servidor | nunca | contenido o firma de la receta | — no puede, por diseño |

El veredicto de verificación se registra en el log encadenado vía petición del cliente: el servidor firma con HMAC el evento *(quién verificó, cuándo, resultado)* sin conocer el contenido verificado.

**Por qué no delegar cifrado ni verificación en el servidor:** la verificación solo vale lo que vale quien la hace. Si el servidor cifrase, tendría las claves y su hackeo expondría la confidencialidad de todo. Si además fuese el árbitro de la validez ("esto es válido"), un atacante que lo controle no necesitaría falsificar ni un solo tag o firma: le bastaría con anunciar "verificado OK" sobre cualquier dato alterado, porque la decisión habría dejado de ser criptográfica. Por eso el punto de verificación debe ser uno que el atacante no controla: con E2E, un servidor comprometido puede alterar o borrar datos (denegación de servicio), pero no puede fabricar un ciphertext o una firma que pasen la comprobación local de los extremos. En una frase para la defensa: *confiamos en el servidor para la disponibilidad, no para la confidencialidad ni la autenticidad*.

**Limitación conocida (documentar en la memoria, sección 6):** la cadena de HMAC de logs detecta manipulaciones parciales (borrados e inserciones), pero no un reescrito *completo* por un atacante que haya robado la clave HMAC del servidor: podría recalcular toda la cadena. Los sistemas reales lo mitigan con envío del log a un custodio externo (append-only, off-site); DocVault no llega a ese punto y se declara como limitación del modelo de confianza local.

---

## 2. Estructura de carpetas

```
DocVault/
│
├── crypto_core/          # Módulos criptográficos puros (sin lógica de negocio)
│   ├── symmetric.py      # Cifrado y descifrado AES-256-GCM
│   ├── asymmetric.py     # ECDSA (firma/verificación), ECDH, generación de claves
│   ├── hashing.py        # HMAC-SHA256, KDF (Argon2id / PBKDF2 / HKDF)
│   └── key_manager.py    # Gestión de IVs, nonces y keystore cifrado
│
├── server/               # Servidor local
│   ├── db.py             # SQLite (decisión 9)
│   ├── ca.py             # Autoridad certificadora simulada
│   └── server.py         # Sockets, escucha de peticiones
│
├── client/               # Interfaz (CLI o GUI)
│   ├── doctor.py
│   ├── patient.py
│   └── pharmacist.py
│
├── tests/                # Pruebas unitarias y negativas (una por módulo de crypto_core)
│   ├── test_symmetric.py    # AES-GCM: roundtrip + mutaciones (ciphertext, tag, nonce, AAD, clave incorrecta)
│   ├── test_asymmetric.py   # ECDSA/ECDH: firma alterada, certificado inválido, clave incorrecta
│   └── test_hashing.py      # KDF / HMAC: sal distinta, log alterado, comparación en tiempo constante
│
└── docs/                 # Memoria, diagramas, justificación de algoritmos
```

**Organización de los tests (decisión):** un archivo de tests por módulo de `crypto_core` (`test_symmetric.py`, `test_asymmetric.py`, `test_hashing.py`), en vez de la agrupación temática positiva/negativa original (`test_crypto.py` + `test_tampering.py`). Motivo: cuando un módulo se rompe, el archivo de pruebas que hay que mirar tiene el mismo nombre y vive a la misma distancia. La separación positivo/negativo se mantiene dentro de cada archivo mediante clases (`TestCifrado` / `TestIntegridad`). Convención de nombres para que `unittest discover` los encuentre: archivo `test_<modulo>.py`, método `test_<escenario>`.

**Regla de dependencias:** `crypto_core` no importa nada de `server` ni de `client`. Las capas superiores dependen de `crypto_core`, nunca al revés. Esto permite probar la criptografía de forma aislada.

---

## 3. Orden de trabajo

El primer código a escribir es `crypto_core`, no el servidor ni la interfaz.

1. **Cifrado AES-GCM.** Función que cifra y devuelve `ciphertext`, `iv` y `tag`. Función que descifra y lanza excepción si la verificación falla. Usar la librería `cryptography` (la excepción es `InvalidTag`).
2. **Prueba de integridad básica.** Un script con `if __name__ == '__main__':` que cifra, descifra y después cambia un solo bit del ciphertext. El código debe lanzar error y no devolver datos basura. No seguir avanzando hasta que esto funcione.
3. **ECDSA.** Generación de claves P-256, firma de la receta canónica, verificación. Prueba negativa: cambiar una dosis y comprobar que la verificación falla.
4. **Hashing de contraseñas y KDF.** Argon2id con sal aleatoria y comparación en tiempo constante. HKDF para las derivaciones (DEK envuelta, clave HMAC).
5. **HMAC y logs encadenados.** Implementación propia según RFC 2104.
6. **Keystore.** PKCS#8 cifrado con AES-256-GCM propio y KEK derivada de la contraseña maestra (ver sección 4).
7. **Servidor y base de datos.** SQLite. Autenticación con contraseña (Argon2id + login bloqueado tras N intentos, error genérico) y control de acceso en el servidor. Fase 2 opcional: TOTP (RFC 6238) con registro de códigos consumidos persistido en la base de datos.
8. **Clientes CLI.** Médico, paciente y farmacéutico.
9. **Pruebas negativas completas** y redacción de la memoria.

---

## 4. Gestión de claves (punto crítico)

El enunciado exige que las claves privadas estén protegidas. El diseño propuesto es:

- **Clave privada del médico y del paciente (decisión 8):** se exporta a PKCS#8 y se cifra con nuestro propio módulo AES-256-GCM (no `BestAvailableEncryption` de `cryptography`, que es opaco). La KEK de ese cifrado se deriva de la contraseña maestra del usuario con Argon2id y una sal propia. Todo el pipeline (KDF → cifrado → permisos) queda visible en `crypto_core` y explicable en la defensa.
- **Uso en memoria:** al firmar, el médico introduce su contraseña maestra en la CLI. La clave se descifra solo en memoria, se usa para firmar y se sobrescribe o descarta después. No se escribe en disco en claro.
- **Secreto maestro del servidor:** raíz de las derivaciones HKDF (clave HMAC de logs, y cualquier otra clave del servidor). Debe estar fuera del código fuente, por ejemplo en una variable de entorno o un fichero con permisos restringidos. La DEK de cada historial NO depende de él (envelope encryption), así que la confidencialidad de los historiales no depende de un único punto de fallo del servidor.
- **Permisos de fichero:** los `.pem`/keystore se crean con permisos `600` (`os.chmod`). Limitación: en Windows `os.chmod` apenas aplica ACL reales; se documenta como limitación (permisos efectivos dependen del sistema).
- **Nonces:** generados aleatoriamente en cada operación y nunca reutilizados con la misma clave. El módulo `key_manager.py` centraliza esta generación para no dispersarla por el código.

---

## 5. Pruebas negativas

El profesor valorará que se demuestre que el sistema falla de forma segura. Escenarios a programar y probar:

| # | Escenario | Comportamiento esperado |
|---|-----------|-------------------------|
| 1 | Inicio de sesión con contraseña incorrecta | Error genérico, sin revelar si el usuario existe. Bloqueo tras N intentos fallidos. |
| 2 | Atacante modifica la dosis de una receta interceptada | La verificación ECDSA falla y la receta se rechaza. |
| 3 | Modificación del tag AES-GCM del historial | Se lanza excepción de integridad (`InvalidTag`). No se devuelven datos. |
| 4 | Reutilización de un token OTP ya usado (replay) | El servidor rechaza el token porque ya está marcado como consumido. **Prueba condicional: solo si se implementa TOTP (decisión 4 pendiente).** |
| 5 | Un usuario pide el historial de otro cambiando el ID en la petición | El servidor responde con denegación. La comprobación se hace en el servidor, no en el cliente. |

Pruebas adicionales recomendadas:

- Cambiar un solo bit del ciphertext, del IV o de la AAD y comprobar que falla.
- Descifrar una receta con la clave privada de otro paciente y comprobar que falla.
- Alterar una entrada intermedia del log encadenado y comprobar que la cadena de HMAC detecta el cambio.
- Verificar que dos cifrados del mismo texto producen ciphertexts distintos (nonces únicos).

---

## 6. Observaciones críticas

Estas son advertencias que conviene resolver antes de empezar a programar, porque afectan a la validez de la práctica:

- **Autoridad de la comprobación de acceso.** La prueba 5 solo es válida si la verificación de propiedad está en el servidor. Si el cliente decide qué historial pedir, la seguridad es nula.
- **Replay de OTP.** Un token marcado como usado necesita estado persistente en el servidor. Si el servidor se reinicia y pierde ese estado, el replay vuelve a ser posible. Conviene guardar el registro de tokens consumidos en la base de datos.
- **Confidencialidad de la receta.** RESUELTO con la decisión de firmar y cifrar (sección 1.5): la receta no es visible para el servidor.
- **Cambio de contraseña del paciente.** RESUELTO con envelope encryption (sección 1.2): cambiar la contraseña solo exige re-envolver la DEK, no re-cifrar el historial.
- **Clave HMAC.** RESUELTO: derivada del secreto maestro con HKDF y `info="log-hmac"` (sección 1.4), lo que cumple la separación sin multiplicar secretos.
- **Simulación de la CA.** Si la CA firma certificados con una clave guardada en el mismo sitio que el servidor, la simulación es válida para la práctica pero no debe presentarse como infraestructura real en la memoria.
- **Memoria de la clave privada.** Python no permite borrar de forma fiable los bytes de memoria. Conviene documentarlo como limitación del lenguaje y no afirmar que la clave queda borrada de RAM.
- **Verificación voluntaria en el punto de uso.** La decisión 1.6 delega la verificación en los clientes (paciente, farmacéutico). Si un cliente malicioso u operativo descuidado no verifica, no hay nada que le obligue. En producción esto se resuelve con auditoría externa; en la práctica es una limitación aceptada del modelo de confianza local y se declara como tal.


---

## 7. Checklist de entrega

- [ ] Justificación de cada algoritmo en la memoria (sección 1).
- [ ] Diagrama de la arquitectura cliente-servidor y de la CA.
- [ ] Diagrama del flujo de la receta: firma, cifrado híbrido, verificación y descifrado.
- [ ] Explicación del keystore y del uso de la contraseña maestra.
- [ ] Las pruebas negativas del enunciado, ejecutables y con resultado documentado (la 4, OTP, solo si se decide implementar TOTP).
- [ ] Sección de limitaciones conocidas (sección 6).
