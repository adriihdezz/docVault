import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

#NOTAS!
#Las funciones devuelven diccionarios para mayor comocidad de guardado en la DB (formato JSON)
#fullCipher se divide y luego se vuelve a juntar porque las pruebas negativas piden ir contra el tag, no contra todo el mensaje cifrado

def generarClave() -> bytes:
    '''Genera la clave'''
    return AESGCM.generate_key(bit_length=256)

def encrypt(key: bytes, plaintext: bytes, aad: bytes | None = None) -> dict:
    '''Cifra el mensaje con AES-256-GCM'''
    nonce = os.urandom(12)
    aes = AESGCM(key)
    fullCipher = aes.encrypt(nonce, plaintext, aad)
    return {"nonce": nonce, "ciphertext": fullCipher[:-16], "tag": fullCipher[-16:]}

def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes | None = None) -> bytes:
    '''Descifra el mensaje y ademas lo verifica, lanzando un InvalidTag en caso de erroneo'''
    aes = AESGCM(key)
    return aes.decrypt(nonce, ciphertext + tag, aad)

#Por borrar, esto era para una comprobacion rapida!
clave = generarClave()
texto = b"Hola buenas tardes"
aad = b"esto son los datos asociados"
aad2 = b"esto no son los datos asociados"

full = encrypt(clave, texto, aad)
print(decrypt(clave, full['nonce'], full['ciphertext'], full['tag'], aad))

'''
ESTE ES EL CODIGO QUE HAY QUE PASAR A LOS TESTS CON UNITTEST (QUITANDO LOS EJEMPLOS)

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
'''