# DocVault

Recetas médicas firmadas digitalmente, de paciente a farmacia. Practica final
de Criptografía: tres CLIs (médico, paciente, farmacéutico) que cargan el
servidor en su propio proceso y se hablan por un canal propio, sin sockets.

- **Firmas:** ECDSA P-256 sobre el JSON canónico de la receta, con
  certificados X.509 emitidos por una CA propia del proyecto.
- **Canal:** ECDHE P-256 firmado en el handshake, claves de sesión con
  HKDF-SHA256 y AES-256-GCM con contador contra replay.
- **Contraseñas:** Argon2id con sal por usuario; el servidor no guarda ningún
  hash de la contraseña maestra, la comprueba desenvolviendo la DEK.
- **Recetas en reposo:** cifradas con AES-256-GCM con una DEK aleatoria
  (envelope encryption), atadas a su receta y a su paciente por la AAD.
- **Auditoría:** log encadenado con HMAC-SHA256; todo evento (altas, recetas,
  consultas, veredictos) queda apuntado y cualquier retoque se detecta.

La memoria del diseño está en `docs/DocVault_plan.md` y el reparto de tareas
día a día en `docs/PLAN_TAREAS.md`.

## Requisitos

- Python 3.12 o superior
- `cryptography` (versión fijada en `requirements.txt`)

## Instalación

```bash
git clone <repositorio>
cd docVault
python -m venv .venv
.venv/Scripts/activate       # Windows; en Linux/Mac: source .venv/bin/activate
pip install -r requirements.txt
```

Todo se ejecuta desde la raíz del proyecto con `python -m`, y las carpetas
`data/` y `trust/` (claves, certificados y base de datos) se crean solas y
nunca se suben al repositorio.

## Puesta en marcha

### 1. La CA (una vez, en su equipo)

```bash
python -m ca.ca init
```

Crea el keystore cifrado de la CA y su certificado autofirmado en `ca/data/`.

### 2. El servidor (una vez, en el equipo del servidor)

```bash
python -m server.server init
```

Pide la contraseña maestra y crea la base de datos en `server/data/` con la
DEK envuelta y la clave de firma del handshake cifrada.

### 3. Copias de confianza

Las CLIs y el servidor no confían en nada que llegue por la red: cada uno
tiene sus anclas copiadas a mano al instalar.

```text
ca/data/ca_cert.pem          ->  server/trust/ca_cert.pem
ca/data/ca_cert.pem          ->  client/trust/ca_cert.pem
server/data/server_public.pem -> client/trust/server_public.pem
```

### 4. Alta del médico (una vez por médico)

El médico genera su par de claves en su equipo, la CA le firma el título y
el administrador crea su cuenta:

```bash
python -m client.doctor
# Opcion 1: alta local -> keystore en client/data/ y CSR en client/data/medico.csr

python -m ca.ca emitir client/data/medico.csr client/data/medico_cert.pem
# en el equipo de la CA: firma la CSR y escribe el certificado del médico

python -m server.admin medico <usuario> client/data/medico_cert.pem
# en el equipo del servidor: da de alta la cuenta y la enlaza con el certificado
```

El certificado tiene que acabar también en `client/data/medico_cert.pem`,
que es donde la CLI del médico lo lee para firmar recetas.

### 5. Alta del farmacéutico (en el equipo del servidor)

```bash
python -m server.admin farmaceutico <usuario>
```

### 6. Los pacientes

Los pacientes no necesitan administrador: se registran desde su propia CLI.

## Las tres CLIs

```bash
python -m client.patient      # registrarse, iniciar sesión y ver su historial
python -m client.doctor       # iniciar sesión, crear recetas y ver historiales
python -m client.pharmacist   # iniciar sesión, verificar recetas y dispensar
```

Al arrancar, cada CLI pide la contraseña maestra del servidor y comprueba
al servidor en el handshake con la clave pública de `client/trust/`. Si la
firma no cuadra, no le manda nada y se cierra. Tras el login, el servidor
devuelve el rol de la cuenta: si no es el de esa CLI, cierra la sesión.

En la farmacia, cada receta se verifica en el propio equipo del farmacéutico
con la CA de `client/trust/`: certificado en vigor en la fecha de emisión,
serie, paciente, firma y caducidad. El veredicto queda en el log del servidor.

## Tests

```bash
python -m unittest discover tests
```

Batería completa con casos positivos y las pruebas negativas del diseño
(§7): dosis cambiada tras firmar, tag de AES-GCM tocado, historial ajeno,
servidor falso en el handshake, replay de mensajes y log manipulado.

## Logs de depuración

Los logs van apagados. Encendidos con la variable de entorno
`DOCVAULT_DEBUG=1`, cuentan el algoritmo y la longitud de clave en cada
paso (por ejemplo "receta guardada: AES-256-GCM con clave de 256 bits");
nunca claves, contraseñas ni datos de recetas.

```bash
DOCVAULT_DEBUG=1 python -m client.patient      # bash
set DOCVAULT_DEBUG=1 && python -m client.patient   # cmd
```

## Estructura

```text
ca/           Autoridad certificadora: init y emisión de certificados
client/       Las tres CLIs y client/connection.py (handshake y canal)
common/       Código compartido: protocolo, receta (JSON canónico), validación
crypto_core/  Criptografía pura: simétrica, asimétrica, X.509, canal, HKDF, keystore
server/       Servidor cargado por las CLIs: server.py, admin.py y db.py
tests/        Batería de unittest
docs/         Memoria del diseño y plan de tareas
```
