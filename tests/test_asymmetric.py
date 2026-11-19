import os
import unittest

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from crypto_core.asymmetric import (
    calculate_shared_secret,
    check_sign,
    generate_private_public_key,
    private_key_from_pkcs8,
    private_key_to_pkcs8,
    public_key_from_bytes,
    public_key_from_pem,
    public_key_to_bytes,
    public_key_to_pem,
    sign,
)


# Lo pruebo asi python3 -m unittest tests.test_asymmetric -v
class TestECDSA(unittest.TestCase):
    def setUp(self):
        # Se ejecuta antes de cada test: prepara datos comunes
        par_claves = generate_private_public_key()
        self.private_key = par_claves[0]
        self.public_key = par_claves[1]
        self.message = "hola".encode()

    # Caso valido
    def test_firma_valida(self):
        firma = sign(self.private_key, self.message)
        self.assertTrue(check_sign(self.public_key, self.message, firma))

    # Casos invalidos
    def test_firma_cambio_1_bit(self):
        firma = sign(self.private_key, self.message)
        # Paso de objeto bytes (inmutable) a bytearray (modificable)
        firma_modificable = bytearray(firma)
        # Cambio el ultimo bit
        firma_modificable[-1] ^= 0x01
        firma = bytes(firma_modificable)
        self.assertFalse(check_sign(self.public_key, self.message, firma))

    def test_mensaje_cambio_1_bit(self):
        firma = sign(self.private_key, self.message)
        mensaje_modificable = bytearray(self.message)
        mensaje_modificable[-1] ^= 0x01
        self.message = bytes(mensaje_modificable)
        self.assertFalse(check_sign(self.public_key, self.message, firma))

    def test_man_in_the_middle(self):
        # Simulo una clave privada del atacante
        clave_privada_atacante, _ = generate_private_public_key()
        firma_atacante = sign(clave_privada_atacante, self.message)
        self.assertFalse(check_sign(self.public_key, self.message, firma_atacante))

    def test_firma_reutilizada(self):
        firma = sign(self.private_key, self.message)
        nuevo_mensaje = b"Hola, este es el nuevo mensaje"
        self.assertFalse(check_sign(self.public_key, nuevo_mensaje, firma))

    def test_firma_vacia(self):
        firma = b""
        self.assertFalse(check_sign(self.public_key, self.message, firma))

    def test_dos_firmas_mismo_mensaje(self):
        # Si firmo dos veces el mismo mensaje tiene que ser distinta la firma
        firma_1 = sign(self.private_key, self.message)
        firma_2 = sign(self.private_key, self.message)
        self.assertNotEqual(firma_1, firma_2)

    def test_clave_publica_distinta(self):
        # Uso otra clave publica del servidor
        _, nueva_clave_publica = generate_private_public_key()

        firma = sign(self.private_key, self.message)
        self.assertFalse(check_sign(nueva_clave_publica, self.message, firma))


class TestECDH(unittest.TestCase):
    def setUp(self):
        par_claves_A = generate_private_public_key()
        self.clave_privada_A = par_claves_A[0]
        self.clave_publica_A = par_claves_A[1]
        par_claves_B = generate_private_public_key()
        self.clave_privada_B = par_claves_B[0]
        self.clave_publica_B = par_claves_B[1]

    # Caso valido (secretos coinciden)
    def test_secreto_coincide(self):
        secreto_A = calculate_shared_secret(self.clave_privada_A, self.clave_publica_B)
        secreto_B = calculate_shared_secret(self.clave_privada_B, self.clave_publica_A)
        self.assertEqual(secreto_A, secreto_B)

    # Caso valido (secreto mide lo que tiene que medir, 32 bytes = 256b)
    def test_secreto_mide_256_bits(self):
        secreto = calculate_shared_secret(self.clave_privada_A, self.clave_publica_B)
        self.assertEqual(len(secreto), 32)

    # Caso invalido (el atacante no puede obtener el secreto)
    def test_atacante_usa_su_clave_privada(self):
        secreto_A = calculate_shared_secret(self.clave_privada_A, self.clave_publica_B)
        # Genero el secreto con otra clave privada
        clave_privada_atacante, _ = generate_private_public_key()
        secreto_atacante = calculate_shared_secret(
            clave_privada_atacante, self.clave_publica_A
        )
        self.assertNotEqual(secreto_A, secreto_atacante)

    # Caso valido (cuando paso la clave publica por el socket y luego la vuelvo a poner como objeto, no tiene que haber problema)
    def test_serializar_deserializar(self):
        clave_publica_B_serializada = public_key_to_bytes(self.clave_publica_B)
        clave_publica_B_deserializada = public_key_from_bytes(
            clave_publica_B_serializada
        )
        secreto_A = calculate_shared_secret(
            self.clave_privada_A, clave_publica_B_deserializada
        )
        secreto_B = calculate_shared_secret(self.clave_privada_B, self.clave_publica_A)

        self.assertEqual(secreto_A, secreto_B)

    # Caso invalido (Si el atacante modifica la clave publica A, los secretos no coincidiran)
    def test_atacante_manipula_clave_publica(self):
        secreto_A = calculate_shared_secret(self.clave_privada_A, self.clave_publica_B)
        _, nueva_clave_publica = generate_private_public_key()
        secreto_B = calculate_shared_secret(self.clave_privada_B, nueva_clave_publica)
        # El atacante modifica la clave publica de A
        self.assertNotEqual(secreto_A, secreto_B)

    # Caso de limitacion de Diffie-Hellman, creo que puede ser buena idea, comprobar que ECDH por si solo no impide
    # que el atacante se haga pasar por la otra persona. Por eso metemos ECDSA, para que esto no pase
    def test_man_in_the_middle(self):
        # El atacante se hace pasar por B
        clave_privada_atacante, clave_publica_atacante = generate_private_public_key()
        secreto_A = calculate_shared_secret(
            self.clave_privada_A, clave_publica_atacante
        )
        secreto_atacante = calculate_shared_secret(
            clave_privada_atacante, self.clave_publica_A
        )
        self.assertEqual(secreto_A, secreto_atacante)

    # Caso invalido (si el atacante modifica los bytes de la clave publica en el socket,
    # el punto deja de estar en la curva y se rechaza antes de usarla)
    def test_bytes_invalidos(self):
        clave_publica_B_serializada = public_key_to_bytes(self.clave_publica_B)
        # Paso de bytes (inmutable) a bytearray (modificable)
        clave_modificable = bytearray(clave_publica_B_serializada)
        # Cambio el ultimo bit de la coordenada
        clave_modificable[-1] ^= 0x01
        with self.assertRaises(ValueError):
            public_key_from_bytes(bytes(clave_modificable))


class TestPKCS8(unittest.TestCase):
    def setUp(self):
        self.private_key, self.public_key = generate_private_public_key()
        self.message = "hola".encode()

    # Caso valido (la clave que recupero es la misma que la original)
    def test_ida_y_vuelta(self):
        bytes_clave = private_key_to_pkcs8(self.private_key)
        clave_recuperada = private_key_from_pkcs8(bytes_clave)
        self.assertEqual(
            clave_recuperada.private_numbers(), self.private_key.private_numbers()
        )

    # Caso valido (la clave recuperada firma y se verifica con la publica original)
    def test_clave_recuperada_firma(self):
        clave_recuperada = private_key_from_pkcs8(
            private_key_to_pkcs8(self.private_key)
        )
        firma = sign(clave_recuperada, self.message)
        self.assertTrue(check_sign(self.public_key, self.message, firma))

    # Caso invalido (una clave que no es de curva eliptica se rechaza)
    def test_clave_rsa_rechazada(self):
        clave_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        bytes_rsa = clave_rsa.private_bytes(
            encoding=Encoding.DER,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption(),
        )
        with self.assertRaises(TypeError):
            private_key_from_pkcs8(bytes_rsa)

    # Caso invalido (bytes que no son una clave)
    def test_bytes_basura(self):
        with self.assertRaises(ValueError):
            private_key_from_pkcs8(os.urandom(64))


class TestPEM(unittest.TestCase):
    def setUp(self):
        _, self.public_key = generate_private_public_key()

    # Caso valido (la clave publica que recupero es la misma que la original)
    def test_ida_y_vuelta(self):
        pem = public_key_to_pem(self.public_key)
        clave_recuperada = public_key_from_pem(pem)
        self.assertEqual(
            public_key_to_bytes(clave_recuperada), public_key_to_bytes(self.public_key)
        )

    # Caso valido (es texto con la cabecera de una clave publica)
    def test_cabecera_pem(self):
        pem = public_key_to_pem(self.public_key)
        self.assertTrue(pem.startswith(b"-----BEGIN PUBLIC KEY-----"))

    # Caso invalido (una clave publica que no es de curva eliptica se rechaza)
    def test_clave_rsa_rechazada(self):
        clave_rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem_rsa = clave_rsa.public_key().public_bytes(
            encoding=Encoding.PEM, format=PublicFormat.SubjectPublicKeyInfo
        )
        with self.assertRaises(TypeError):
            public_key_from_pem(pem_rsa)


if __name__ == "__main__":
    unittest.main()
