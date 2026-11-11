import unittest
from cryptography.hazmat.primitives.asymmetric import ec
from crypto_core.asymmetric import generate_public_private_key, sign, check_sign


# Lo pruebo asi python3 -m unittest tests_asymmetric -v
class TestECDSA(unittest.TestCase):
    def setUp(self):
        # Se ejecuta antes de cada test: prepara datos comunes
        par_claves = generate_public_private_key()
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
        clave_privada_atacante, _ = generate_public_private_key()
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
        _, nueva_clave_publica = generate_public_private_key()
        firma = sign(self.private_key, self.message)
        self.assertFalse(check_sign(nueva_clave_publica, self.message, firma))


if __name__ == "__main__":
    unittest.main()
