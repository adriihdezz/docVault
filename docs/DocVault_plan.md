# DocVault: plan de proyecto

Sistema de gestión de historiales médicos y recetas electrónicas con criptografía aplicada. Este documento recoge las decisiones de diseño, la estructura del código, la gestión de claves, el orden de trabajo y las pruebas negativas.

---

## 1. Decisiones criptográficas

Cada algoritmo se elige para cubrir un requisito concreto. Estas justificaciones son las que deben ir en la memoria.

### 1.1 Contraseñas (autenticación)

- **Algoritmo:** Argon2id (preferido) o PBKDF2-HMAC-SHA256 con un número alto de iteraciones.
- **Sal:** aleatoria de 16 bytes por usuario, generada con `secrets.token_bytes`, almacenada junto al hash.
- **Justificación:** son funciones de derivación lentas y con coste configurable. Un atacante que obtenga la base de datos no puede probar contraseñas a gran velocidad. La sal evita ataques con tablas precalculadas y hace que dos usuarios con la misma contraseña tengan hashes distintos.
- **Comparación:** `hmac.compare_digest`, nunca `==`, para evitar ataques de temporización.

### 1.2 Historial médico (cifrado simétrico)

- **Algoritmo:** AES-256-GCM (cifrado autenticado con datos asociados, AEAD).
- **Clave:** dos opciones posibles.
  - Derivada de la contraseña del paciente con Argon2id o PBKDF2 y una sal propia. Es la opción más natural para el modelo de uso, pero implica que si el paciente cambia su contraseña hay que re-cifrar el historial.
  - Clave aleatoria de 256 bits almacenada cifrada en el keystore del sistema, con la clave maestra del servidor. Es más simple de rotar.
- **IV/Nonce:** 96 bits aleatorios por cada cifrado. Nunca se repite con la misma clave, ya que reutilizar un nonce en GCM compromete la confidencialidad y la autenticidad.
- **Salida:** `ciphertext`, `iv` y `tag`. El tag de 128 bits es lo que detecta cualquier modificación.
- **Datos asociados (AAD):** el ID del paciente y la versión del registro. Así, un ciphertext válido de un paciente no puede trasladarse a otro sin que falle la verificación.

### 1.3 Recetas (firmas digitales)

- **Algoritmo:** ECDSA sobre la curva P-256 con SHA-256.
- **Qué se firma:** una representación canónica de la receta (JSON con claves ordenadas: paciente, médico, medicamento, dosis, fecha, ID). Firmar el hash del contenido canónico equivale a firmar el contenido completo, pero sin ambigüedades de serialización.
- **Justificación:** claves más cortas que RSA para el mismo nivel de seguridad, firmas más pequeñas y generación de claves rápida. La verificación con la clave pública del médico demuestra autoría e integridad.
- **Certificado del médico:** la clave pública del médico va en un certificado emitido por la CA simulada (`server/ca.py`), que la firma con su propia clave.

### 1.4 Integridad de metadatos (HMAC)

- **Algoritmo:** HMAC-SHA256.
- **Uso:** protege los logs de acceso y los identificadores de recetas frente a manipulaciones.
- **Clave:** una clave HMAC secreta del servidor, separada de cualquier otra clave. Un HMAC sin clave secreta no aporta nada frente a un atacante que pueda recalcular el hash.
- **Encadenamiento:** cada entrada de log incluye el HMAC de la anterior, para detectar también borrados e inserciones en medio del registro.

### 1.5 Intercambio de claves (receta para el paciente)

- **Opción recomendada:** cifrado híbrido con ECDH.
  1. El médico genera un par efímero ECDH sobre P-256.
  2. Calcula el secreto compartido con la clave pública del paciente.
  3. Deriva una clave AES con HKDF-SHA256 a partir del secreto compartido.
  4. Cifra la receta con AES-256-GCM.
  5. Envía la clave pública efímera, el nonce, el ciphertext y el tag.
- **Justificación:** el paciente descifra con su clave privada ECDH. La clave efímera aporta secreto hacia delante.
- **Alternativa:** RSA-OAEP para envolver la clave AES. Válida, pero se apoya en otra familia de algoritmos y no aprovecha la curva elegida para las firmas.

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
│   ├── db.py             # SQLite o JSON
│   ├── ca.py             # Autoridad certificadora simulada
│   └── server.py         # Sockets, escucha de peticiones
│
├── client/               # Interfaz (CLI o GUI)
│   ├── doctor.py
│   ├── patient.py
│   └── pharmacist.py
│
├── tests/                # Pruebas unitarias y negativas
│   ├── test_crypto.py
│   └── test_tampering.py # Modificación de firmas, MACs y tags
│
└── docs/                 # Memoria, diagramas, justificación de algoritmos
```

**Regla de dependencias:** `crypto_core` no importa nada de `server` ni de `client`. Las capas superiores dependen de `crypto_core`, nunca al revés. Esto permite probar la criptografía de forma aislada.

---

## 3. Orden de trabajo

El primer código a escribir es `crypto_core`, no el servidor ni la interfaz.

1. **Cifrado AES-GCM.** Función que cifra y devuelve `ciphertext`, `iv` y `tag`. Función que descifra y lanza excepción si la verificación falla. Usar la librería `cryptography` (la excepción es `InvalidTag`).
2. **Prueba de integridad básica.** Un script con `if __name__ == '__main__':` que cifra, descifra y después cambia un solo bit del ciphertext. El código debe lanzar error y no devolver datos basura. No seguir avanzando hasta que esto funcione.
3. **ECDSA.** Generación de claves P-256, firma de la receta canónica, verificación. Prueba negativa: cambiar una dosis y comprobar que la verificación falla.
4. **Hashing de contraseñas y KDF.** Argon2id o PBKDF2, con sal aleatoria y comparación en tiempo constante.
5. **HMAC y logs encadenados.**
6. **Keystore.** Almacenamiento de claves privadas cifradas (ver sección 4).
7. **Servidor y base de datos.** Autenticación, control de acceso y OTP.
8. **Clientes CLI.** Médico, paciente y farmacéutico.
9. **Pruebas negativas completas** y redacción de la memoria.

---

## 4. Gestión de claves (punto crítico)

El enunciado exige que las claves privadas estén protegidas. El diseño propuesto es:

- **Clave privada del médico y del paciente:** se guarda en un fichero `.pem` cifrado. La clave de cifrado del fichero se deriva de una contraseña maestra con PBKDF2 o Argon2id y una sal propia. El formato es PKCS#8 cifrado.
- **Uso en memoria:** al firmar, el médico introduce su contraseña maestra en la CLI. La clave se descifra solo en memoria, se usa para firmar y se sobrescribe o descarta después. No se escribe en disco en claro.
- **Clave maestra del servidor:** se usa para cifrar las claves de historial si se elige la opción de clave aleatoria. Debe estar fuera del código fuente, por ejemplo en una variable de entorno o un fichero con permisos restringidos.
- **Permisos de fichero:** los `.pem` y el keystore se crean con permisos `600`.
- **Nonces:** generados aleatoriamente en cada operación y nunca reutilizados con la misma clave. El módulo `key_manager.py` centraliza esta generación para no dispersarla por el código.

---

## 5. Pruebas negativas

El profesor valorará que se demuestre que el sistema falla de forma segura. Escenarios a programar y probar:

| # | Escenario | Comportamiento esperado |
|---|-----------|-------------------------|
| 1 | Inicio de sesión con contraseña incorrecta | Error genérico, sin revelar si el usuario existe. Bloqueo tras N intentos fallidos. |
| 2 | Atacante modifica la dosis de una receta interceptada | La verificación ECDSA falla y la receta se rechaza. |
| 3 | Modificación del tag AES-GCM del historial | Se lanza excepción de integridad (`InvalidTag`). No se devuelven datos. |
| 4 | Reutilización de un token OTP ya usado (replay) | El servidor rechaza el token porque ya está marcado como consumido. |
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
- **Confidencialidad de la receta.** El plan firma la receta, lo que garantiza autoría e integridad, pero no la oculta. Si la receta debe ser confidencial frente al servidor, hay que cifrarla además de firmarla (punto 1.5).
- **Cambio de contraseña del paciente.** Si la clave del historial depende de la contraseña, cambiarla obliga a re-cifrar todo el historial. Decidir esto al principio evita rehacer código.
- **Clave HMAC.** Debe ser distinta de cualquier clave de cifrado y estar protegida igual que las demás claves del sistema.
- **Simulación de la CA.** Si la CA firma certificados con una clave guardada en el mismo sitio que el servidor, la simulación es válida para la práctica pero no debe presentarse como infraestructura real en la memoria.
- **Memoria de la clave privada.** Python no permite borrar de forma fiable los bytes de memoria. Conviene documentarlo como limitación del lenguaje y no afirmar que la clave queda borrada de RAM.

---

## 7. Checklist de entrega

- [ ] Justificación de cada algoritmo en la memoria (sección 1).
- [ ] Diagrama de la arquitectura cliente-servidor y de la CA.
- [ ] Diagrama del flujo de la receta: firma, cifrado híbrido, verificación y descifrado.
- [ ] Explicación del keystore y del uso de la contraseña maestra.
- [ ] Las cinco pruebas negativas del enunciado, ejecutables y con resultado documentado.
- [ ] Sección de limitaciones conocidas (sección 6).
