# Desarrollo de una aplicación que utilice criptografía

*Práctica final de Criptografía y Seguridad Informática — uc3m*

---

## Objetivo

El objetivo de esta práctica es que los alumnos conozcan y aprendan a utilizar librerías criptográficas para afianzar los conceptos estudiados en teoría y, especialmente, para aprender a tomar decisiones de implementación seguras. Se proporciona un enunciado para crear un programa/aplicación cuya funcionalidad ha de ser escogida por los alumnos, pero que debe integrar una serie de operaciones criptográficas y justificar las decisiones de diseño adoptadas.

## Descripción

El programa que se debe implementar en esta práctica debe realizarse en Python o Java y ha de implementar de forma obligatoria las siguientes funciones criptográficas:

1. Registro y autenticación de usuarios
2. Cifrado/descifrado simétrico y/o asimétrico (o con cifrado autenticado)
3. Generación/verificación de etiquetas de autenticación de mensajes (e.g., mediante HMAC con una función hash segura) (o con cifrado autenticado)
4. Generación/verificación de firma digital

En todo momento es necesario utilizar algoritmos que se utilicen en la actualidad y que no hayan sido comprometidos. Así, por ejemplo, DES no se debe utilizar, debiéndose utilizar AES en su lugar.

### 1. Registro y autenticación de usuarios

Cada grupo puede escoger el método de autenticación de usuarios que considere más adecuado en cada caso:

- Basado en algo que sabemos: contraseñas; se deben almacenar convenientemente y a ser posible que sean robustas. Esta será la opción mínima obligatoria.
- Basado en algo que tenemos: token, pudiendo ser un mensaje al móvil, un tipo de tarjeta, etc. Hay múltiples alternativas.
- Basado en algo que somos: rasgo biométrico, desde la huella dactilar, hasta la imagen facial o el iris, entre otros.

### 2. Cifrado y descifrado simétrico y/o asimétrico

En algún momento, en el sistema a desarrollar se tiene que producir un cifrado y descifrado de información, pudiéndose comprobar el resultado de dichas operaciones. Siempre que sea posible y tenga sentido su uso, se utilizará cifrado autenticado. Si las operaciones son transparentes para el usuario, se podrá mostrar información de depuración suficiente para demostrar su funcionamiento, pero nunca claves, contraseñas u otros secretos.

En lo referente a la generación de claves hay que considerar lo siguiente:

- Las claves han de tener una longitud apropiada para el algoritmo utilizado y generarse de un modo que se considere criptográficamente seguro. Importante, evitar claves, IVs o nonces constantes. Los IVs/nonces deberán generarse y gestionarse conforme a los requisitos del modo de operación utilizado y nunca reutilizarse cuando ello comprometa la seguridad.

### 3. Generación/verificación de etiquetas de autenticación de mensajes

La información de valor que se intercambie o almacene, cuando no se utilice un esquema de cifrado autenticado, deberá disponer de un mecanismo de autenticación/integridad adecuado.

Es recomendable mostrar el resultado en un log o en un mensaje de depuración, junto con el tipo de algoritmo y la longitud de clave utilizada.

### 4. Generación/verificación de firma digital

Se generarán y verificarán firmas digitales sobre algún tipo de información relevante para la aplicación. Se utilizarán algoritmos y parámetros actuales (por ejemplo, ECDSA con curvas segura). La aplicación deberá comprobar correctamente el resultado de la verificación y rechazar firmas modificadas o inválidas. Las claves privadas deberán almacenarse protegidas

En el caso mínimo será el propio sistema el que genere las firmas, pero dependiendo de las necesidades del sistema podría ser adecuado que las generasen los propios usuarios. La verificación como mínimo se realizará de forma automática (reflejando el resultado en un log o mensaje de depuración) o permitiendo a los usuarios solicitar dicha verificación.

En lo referente a la generación de claves hay que considerar lo siguiente:

- Las claves asimétricas han de tener una longitud apropiada y en relación con el algoritmo que se esté utilizando.

Es recomendable mostrar el resultado en un log o en un mensaje de depuración, junto con el tipo de algoritmo y la longitud de clave utilizada.

### 5. Generación y almacenamiento de claves

Las claves son elementos que han de estar protegidos frente a posibles ataques, aunque hay que considerar las diferencias entre cifrado simétrico, asimétrico, firma digital y HMAC:

- Simétrico: dado que la clave de cifrado es la misma que la de descifrado, ésta podría estar:
  - Almacenada en un fichero/base de datos únicamente si existe una necesidad real. En ese caso, al tratarse de una clave secreta, deberá almacenarse protegida y con permisos de acceso restrictivos.
  - También es posible no almacenar la clave:
    - Si la clave se proporciona externamente en el momento de uso, evitando almacenarla de forma persistente en la aplicación.
    - Si se deriva/genera a partir de una contraseña del usuario.
- Etiquetas de autenticación de mensajes: en la generación de MACs se utiliza una única clave, de modo que las consideraciones son las establecidas para el cifrado simétrico.
- Cifrado asimétrico/firma digital: las claves pública y privada tienen funciones diferentes. La clave privada deberá mantenerse confidencial y almacenarse protegida; la clave pública podrá distribuirse, pero cuando sea necesario vincularla de forma fiable con una identidad deberá utilizarse un mecanismo de autenticación adecuado, por ejemplo certificados y una PKI.

Hay que remarcar la importancia de que las claves tengan la longitud y entropía apropiada, así como que se almacenen adecuadamente.

### Otras consideraciones

Las fuentes de aleatoriedad utilizadas para claves, sales, IVs y nonces deberán ser criptográficamente seguras.

La aplicación deberá gestionar explícitamente los errores de verificación: un MAC, tag o firma inválidos deben provocar el rechazo de los datos y no continuar el procesamiento como si fueran válidos.

Se deberán realizar pruebas negativas, además de las pruebas de funcionamiento: modificación del ciphertext/tag/MAC, firma alterada, clave o contraseña incorrecta y, cuando sea aplicable, reutilización o repetición de mensajes.

Las dependencias criptográficas utilizadas deberán indicarse en la memoria junto con su versión o mecanismo reproducible de instalación.

### Calidad del software

Todos los códigos entregados tienen que cumplir unos estándares mínimos de calidad: código estructurado y legible, comentarios cuando sean necesarios, validación de entradas, tratamiento de excepciones, separación razonable entre lógica de aplicación y operaciones criptográficas, y pruebas reproducibles. Se valorarán especialmente las pruebas que demuestren que la aplicación falla de forma segura ante entradas manipuladas o credenciales incorrectas.

---

## Evaluación

La siguiente tabla resume la calificación de la práctica. La parte de implementación y memoria se calificará sobre 10 puntos y la defensa sobre 20 puntos, para un total de 30 puntos. La defensa podrá incluir preguntas individuales destinadas a comprobar la comprensión del código y de las decisiones criptográficas adoptadas.

| Criterio | Puntuación máxima |
|---|---|
| Autenticación de usuarios | 1,5 |
| Cifrado y descifrado: elección correcta de algoritmos, modos y parámetros | 1,5 |
| Integridad/autenticación de mensajes | 1,0 |
| Firma digital: generación, verificación y tratamiento de errores | 1,5 |
| Generación, almacenamiento y gestión de claves/IVs/nonces | 2,0 |
| Calidad del software | 2,5 |
| **IMPLEMENTACIÓN Y MEMORIA** | **10** |
| Demostración y funcionamiento de la aplicación | 7 |
| Comprensión y justificación de las decisiones de seguridad | 7 |
| Respuesta a preguntas y capacidad para identificar errores/ataques | 6 |
| **DEFENSA** | **20** |
| **TOTAL** | **30** |

---

## Entregable

Se realizará un entregable que deberá responder a las preguntas aquí planteadas y no excederse de la longitud indicada. Además, se debe presentar el código asociado, debidamente documentado y utilizando buenas prácticas de programación y diseño de software. El proyecto deberá poder ejecutarse a partir de las instrucciones proporcionadas y no deberá contener secretos reales, credenciales, claves privadas ni datos personales innecesarios. El incumplimiento de estos criterios podrá penalizarse en la puntuación correspondiente.

## Entregable

**Grupo:**

**ID de grupo de prácticas:**

**Nombre de todos los alumnos:**

**Correo de todos los alumnos:**

**Repositorio de código (enlace) si lo hubiera:**

Responda a las siguientes preguntas. Incluya capturas de pantalla que soporten sus argumentos.

- ¿Cuál es el propósito de su aplicación? ¿Cuál es su estructura interna?
- ¿Cómo se realiza la autenticación de usuarios? ¿Qué mecanismos y algoritmos ha utilizado y por qué? Detalle cómo se almacenan las contraseñas, qué parámetros se han utilizado, etc.
- ¿Para qué utiliza cifrado simétrico, asimétrico o ambos? ¿Qué algoritmos, modos y parámetros ha utilizado y por qué? Explique cómo se generan y gestionan las claves, IVs y nonces, y cómo se evita su reutilización cuando sea relevante.
- ¿Cómo garantiza la integridad y autenticidad de los datos? Explique si utiliza MAC/HMAC o cifrado autenticado (AEAD), qué algoritmos ha elegido, cómo gestiona las claves y qué ocurre en la aplicación cuando la verificación falla.
- ¿Para qué utiliza la firma digital? ¿Qué algoritmo y parámetros ha utilizado y por qué? ¿Cómo se generan, almacenan y protegen las claves? Muestre una prueba en la que una firma modificada o inválida sea correctamente rechazada.
- Indique las pruebas realizadas para garantizar la calidad y seguridad del código. Incluya pruebas positivas y negativas y describa, al menos, tres errores o ataques relevantes para su aplicación y cómo se mitigan.
- Indique las librerías criptográficas y versiones utilizadas, así como los pasos necesarios para instalar dependencias y ejecutar la aplicación desde un entorno limpio.

El límite de páginas es de 13 páginas, excluyendo la portada y los anexos. El tamaño de letra debe ser 11, con interlineado simple, de tipo Calibri/ Arial o Times New Roman.
