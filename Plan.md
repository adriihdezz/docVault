
#### Funcionamiento de la app

Tenemos los siguientes usuarios:
- Paciente
- Medico
- Farmaceutico

El **paciente** se registra en la app y tiene las siguientes acciones:
- Ver historial medico
El **medico** se registra en la app y tiene las siguientes acciones:
- Generar recetas medicas (para cada paciente)
El **farmaceutico** se registra en la app y tiene las siguientes acciones:
- Vender productos a partir de las recetas de cada paciente

Todas estas acciones dependen de un servidor central.
El servidor realiza las siguientes acciones:
- **Acciones para todos los usuarios:**
	- Registra usuarios
	- Una vez registrados, cuando el usuario quiere iniciar sesion, comprueba los datos del usuario
	- Guardar las claves publicas de cada usuario
	- Guardar las DEK de cada usuario envueltas con la KEK
	- Guardar los documentos cifrados de cada usuario 
- **Acciones para el paciente:**
	- Cuando el paciente queire ver el historial medico, el servidor se lo da
- **Acciones para el medico:**
	- Cuando el medico genera una receta, el servidor la guarda asociada a cada paciente
- **Acciones para el farmaceutico:**
	- Cuando el paciente viene a comprar sus productos, el servidor revisa que recetas tiene asociadas y se las da al farmaceutico.


#### Decisiones
- Generador de contrasenias para el usuario
- Generador de claves para los algoritmos
- Algoritmo para confidencialidad
	- Como pasamos las claves tambien
- Algoritmo para garantizar la integridad de las comunicaciones
- Algoritmo para verificar el no repudio de cada mensaje


**<u>Contraseñas</u>**
El usuario crea su propia contraseña, con un mínimo de 16 caracteres, de los cuales como mínimo debe haber 1 mayúscula, 1 número y 1 carácter especial. Después, el servidor almacenará su correspondiente hash; para ello vamos a usar `Argon2id`.

**<u>Comunicación entre usuarios y servidor</u>****
Para que se puedan comunicar usuarios y servidor, necesitamos pasar datos cifrados por un canal inseguro. Para ello vamos a usar `AES-GCM`, ya que nos proporciona **integridad, confidencialidad y autenticidad** (entre quienes poseen la clave).
Para evitar ataques de replicación, usamos un número de secuencia en los datos asociados, que no se cifran pero sí se autentican.
Necesitamos usar un algoritmo para intercambiar la clave de AES-GCM. La mejor opción es el uso de `Firma Digital + Diffie-Hellman con curvas elípticas (ECDH)`. La firma es necesaria para que no haya ataques de suplantación, como el _man-in-the-middle_.

**<u>Firmas digitales</u>**
Cada usuario tendrá su clave privada y su clave pública. El servidor central tiene que almacenar las claves públicas; no hace falta ocultarlas, solo tenemos que verificar su integridad.
Además, cada médico firmará con su clave privada las recetas e informes que emita, para garantizar el no repudio. El servidor verificará la firma con la clave pública del médico y la almacenará junto al documento, de modo que cualquiera pueda comprobar después quién lo emitió y que no ha sido modificado.

**<u>Almacenamiento de recetas e historiales</u>**
Para almacenar las recetas y el historial de cada paciente, vamos a guardar todo en la base de datos, pero para que no se vea en texto claro:
1. El servidor va a tener una clave **KEK**, que está guardada en un archivo.
2. Cada vez que se registra un usuario, el servidor genera una clave **DEK**, que guarda cifrándola con su clave KEK.
3. Lo que se guarda, por tanto, es la clave DEK de cada usuario envuelta con la clave KEK.
4. Para descifrar los datos de informes o historiales, se desencripta la clave envuelta con la KEK y ya se puede usar.