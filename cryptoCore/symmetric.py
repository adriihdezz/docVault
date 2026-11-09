import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

#Crytography trabaja sobre cadenas de bytes
data=b'Este es un mensaje super secereto'
aad=b'Estos son los datos asociados sin encriptar'
key = AESGCM.generate_key(bit_length=256)

#El nonce tiene que ser random
nonce = os.urandom(12)

#Comoo aesgcm es una clase, inicializo con la key de antes y despues hago uso del resto
aes = AESGCM(key)
mensajeC = aes.encrypt(nonce, data, aad)
mensaje = aes.decrypt(nonce, mensajeC, aad)

#muestra el mensaje como quedaba cifrado y descifrado finalmente
print(mensajeC)
print(mensaje)

#Los bytes tal cual son como una tupla, inmutables. Por tanto, para modificar una copia hay que usar bytesarray
copiaMensaje = bytearray(mensajeC)
copiaMensaje[0] ^=1 #^= hace XOR, por lo que el primer BYTE hace XOR con 1 BIT, es decir, le altera una unidad
copiaNonce = bytearray(nonce)
copiaNonce[0] ^= 1
copiaAad = bytearray(aad)
copiaAad[0] ^=1

try:
    aes.decrypt(nonce, bytes(copiaMensaje), aad)
    print("Fallo, se ha descifrado un mensaje manipulado") #Si llega aqui seria rarillo
except InvalidTag:
    print("Ok, verificacion fallida y los datos han sido rechazados")

try:
    aes.decrypt(bytes(copiaNonce), mensajeC, aad)
    print("Fallo, se ha descifrado un mensaje manipulado") #Si llega aqui seria rarillo
except InvalidTag:
    print("Ok, verificacion fallida y los datos han sido rechazados")

try:
    aes.decrypt(nonce, mensajeC, bytes(copiaAad))
    print("Fallo, se ha descifrado un mensaje manipulado") #Si llega aqui seria rarillo
except InvalidTag:
    print("Ok, verificacion fallida y los datos han sido rechazados")