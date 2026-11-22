import unittest

from crypto_core import asymmetric, channel

# Lo pruebo asi python -m unittest tests.test_channel -v


class TestHandshake(unittest.TestCase):
    def setUp(self):
        # La clave a largo plazo del servidor (la que un dia estara en trust/)
        self.server_key, self.server_public = asymmetric.generate_private_public_key()

    # --- Positivos: lo que debe funcionar ---

    # El transcript empieza por la etiqueta de protocolo y mide lo que tienen
    # que medir todas sus piezas: 11 + 65 + 65 + 32 + 32
    def test_transcript_estructura(self):
        yA = b"a" * 65
        yB = b"b" * 65
        n_c = b"c" * 32
        n_s = b"d" * 32

        acta = channel.transcript(yA, yB, n_c, n_s)

        self.assertTrue(acta.startswith(b"DocVault-v1"))
        self.assertEqual(len(acta), 11 + 65 + 65 + 32 + 32)
        self.assertEqual(acta[11:76], yA)
        self.assertEqual(acta[76:141], yB)
        self.assertEqual(acta[141:173], n_c)
        self.assertEqual(acta[173:205], n_s)

    # El transcript con las mismas piezas siempre es el mismo
    def test_transcript_determinista(self):
        acta_1 = channel.transcript(b"a" * 65, b"b" * 65, b"c" * 32, b"d" * 32)
        acta_2 = channel.transcript(b"a" * 65, b"b" * 65, b"c" * 32, b"d" * 32)
        self.assertEqual(acta_1, acta_2)

    # El saludo del cliente son los 97 bytes del protocolo: yA (65) + N_C (32)
    def test_client_hello_formato(self):
        _, hello = channel.client_hello()

        self.assertEqual(len(hello), channel.HELLO_LEN)

        # El primer trozo es una clave publica de verdad: se puede cargar
        # y es de la curva del proyecto
        yA = hello[: channel.TAMANO_Y]
        clave_publica = asymmetric.public_key_from_bytes(yA)
        self.assertEqual(clave_publica.curve.name, "secp256r1")

        # Y el nonce mide 32
        self.assertEqual(channel.TAMANO_NONCE, len(hello[channel.TAMANO_Y :]))

    # Cada saludo genera claves y nonces nuevos: dos hellos no coinciden
    def test_client_hello_siempre_distinto(self):
        _, hello_1 = channel.client_hello()
        _, hello_2 = channel.client_hello()
        self.assertNotEqual(hello_1, hello_2)

    # El servidor responde yB || N_S || firma, y la firma es sobre el acta
    # con las piezas buenas: el cliente podra verificarla con la publica
    def test_server_hello_formato_y_firma(self):
        _, hello = channel.client_hello()
        _, reply = channel.server_hello(self.server_key, hello)

        yA = hello[: channel.TAMANO_Y]
        n_c = hello[channel.TAMANO_Y :]
        yB = reply[: channel.TAMANO_Y]
        n_s = reply[channel.TAMANO_Y : channel.TAMANO_Y + channel.TAMANO_NONCE]
        firma = reply[channel.TAMANO_Y + channel.TAMANO_NONCE :]

        # yB es una clave publica de verdad de la misma curva
        asymmetric.public_key_from_bytes(yB)

        # N_S mide 32
        self.assertEqual(len(n_s), channel.TAMANO_NONCE)

        # La firma verifica contra el acta rearmada: es lo que hara el
        # cliente el dia 6 con verify_server_hello
        acta = channel.transcript(yA, yB, n_c, n_s)
        self.assertTrue(asymmetric.check_sign(self.server_public, acta, firma))

    # --- Negativos de formato ---
    # (los de firma y claves de sesion vienen con verify_server_hello, dia 6;
    # y el servidor falso de verdad es la prueba negativa 5, con Connection)

    # Un saludo que no mide 97 bytes se rechaza antes de parsear nada
    def test_server_hello_longitud_mal(self):
        _, hello = channel.client_hello()

        # Un byte de mas, uno de menos y hasta basura vacia
        for mal in (hello + b"x", hello[:-1], b""):
            with self.assertRaises(ValueError):
                channel.server_hello(self.server_key, mal)


if __name__ == "__main__":
    unittest.main()
