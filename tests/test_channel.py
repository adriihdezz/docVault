import os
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


class TestVerifyServerHello(unittest.TestCase):
    def setUp(self):
        # La clave a largo plazo del servidor y su respuesta a un hello real
        self.server_key, self.server_public = asymmetric.generate_private_public_key()
        _, self.hello = channel.client_hello()
        _, self.reply = channel.server_hello(self.server_key, self.hello)

    # --- Positivos ---

    # La respuesta buena verifica sin lanzar nada
    def test_verificar_respuesta_valida(self):
        channel.verify_server_hello(self.server_public, self.hello, self.reply)

    # --- Negativos ---

    # Un byte cambiado en yB: el acta rearmada ya no es la que se firmo
    def test_reply_yb_cambiado(self):
        reply = bytearray(self.reply)
        reply[0] ^= 0x01
        with self.assertRaises(channel.HandshakeError):
            channel.verify_server_hello(self.server_public, self.hello, bytes(reply))

    # Un byte cambiado en N_S: el acta cambia igual
    def test_reply_ns_cambiado(self):
        reply = bytearray(self.reply)
        reply[channel.TAMANO_Y] ^= 0x01
        with self.assertRaises(channel.HandshakeError):
            channel.verify_server_hello(self.server_public, self.hello, bytes(reply))

    # Respuesta truncada: no llega ni a tener yB y N_S enteros
    def test_reply_demasiado_corto(self):
        with self.assertRaises(channel.HandshakeError):
            channel.verify_server_hello(self.server_public, self.hello, b"corta")

    # Servidor falso: firma con OTRA clave, con la clave publica del
    # servidor de verdad no verifica nunca
    def test_servidor_falso(self):
        clave_falsa, _ = asymmetric.generate_private_public_key()
        _, reply_falsa = channel.server_hello(clave_falsa, self.hello)
        with self.assertRaises(channel.HandshakeError):
            channel.verify_server_hello(self.server_public, self.hello, reply_falsa)


class TestClavesSesion(unittest.TestCase):
    def setUp(self):
        # Handshake de verdad: el servidor responde con una clave cualquiera
        server_key, _ = asymmetric.generate_private_public_key()
        self.priv_cliente, self.hello = channel.client_hello()
        self.priv_servidor, self.reply = channel.server_hello(server_key, self.hello)

        self.n_c = self.hello[channel.TAMANO_Y :]
        self.n_s = self.reply[channel.TAMANO_Y : channel.REPLY_MIN]

        # Cada lado carga la clave publica del otro y calcula el secreto
        pub_servidor = asymmetric.public_key_from_bytes(self.reply[: channel.TAMANO_Y])
        pub_cliente = asymmetric.public_key_from_bytes(self.hello[: channel.TAMANO_Y])
        self.secreto_cliente = asymmetric.calculate_shared_secret(
            self.priv_cliente, pub_servidor
        )
        self.secreto_servidor = asymmetric.calculate_shared_secret(
            self.priv_servidor, pub_cliente
        )

    # --- Positivos ---

    # Ambos lados derivan exactamente las mismas claves: misma sal y mismo
    # secreto ECDH en los dos
    def test_ambos_lados_iguales(self):
        self.assertEqual(self.secreto_cliente, self.secreto_servidor)

        claves_cliente = channel.derive_session_keys(
            self.secreto_cliente, self.n_c, self.n_s
        )
        claves_servidor = channel.derive_session_keys(
            self.secreto_servidor, self.n_c, self.n_s
        )
        self.assertEqual(claves_cliente, claves_servidor)

    # Las cuatro piezas con sus tamanos: clave 32 (AES-256) e IV 12 (GCM)
    def test_estructura_de_las_claves(self):
        claves = channel.derive_session_keys(self.secreto_cliente, self.n_c, self.n_s)

        self.assertEqual(len(claves["c2s_key"]), 32)
        self.assertEqual(len(claves["c2s_iv"]), 12)
        self.assertEqual(len(claves["s2c_key"]), 32)
        self.assertEqual(len(claves["s2c_iv"]), 12)

        # Y un sentido no reutiliza la clave del otro, ni la IV
        self.assertNotEqual(claves["c2s_key"], claves["s2c_key"])
        self.assertNotEqual(claves["c2s_iv"], claves["s2c_iv"])

    # --- Negativos ---

    # Con otros nonces (otro handshake) las claves cambian aunque el secreto
    # ECDH fuera el mismo: las claves estan atadas a ESTE handshake
    def test_otro_handshake_otras_claves(self):
        claves_1 = channel.derive_session_keys(self.secreto_cliente, self.n_c, self.n_s)
        claves_2 = channel.derive_session_keys(
            self.secreto_cliente, self.n_c, os.urandom(32)
        )
        self.assertNotEqual(claves_1, claves_2)


if __name__ == "__main__":
    unittest.main()
