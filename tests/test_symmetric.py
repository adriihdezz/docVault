"""Tests de crypto_core/symmetric.py (AES-256-GCM)"""

import os
import unittest

from cryptography.exceptions import InvalidTag

from crypto_core import symmetric


class TestCifrado(unittest.TestCase):
    """Camino positivo: lo que debe funcionar, funciona."""

    def setUp(self):
        """Se ejecuta antes de CADA test: estado fresco en cada uno."""
        self.clave = symmetric.generate_key()
        self.texto = b"Esto es una prueba para comprobar que todo funciona :)"
        self.aad = b"y esto son los datos asociados"

    def test_roundtrip(self):
        """Cifrar y descifrar con los parámetros correctos devuelve el texto original."""
        resultado = symmetric.encrypt(self.clave, self.texto, self.aad)
        claro = symmetric.decrypt(
            self.clave,
            resultado["nonce"],
            resultado["ciphertext"],
            resultado["tag"],
            self.aad,
        )
        self.assertEqual(claro, self.texto)

    def test_nonces_unicos(self):
        """Dos cifrados del mismo texto producen nonce y ciphertext distintos."""
        r1 = symmetric.encrypt(self.clave, self.texto, self.aad)
        r2 = symmetric.encrypt(self.clave, self.texto, self.aad)

        # Como el cifrado de AES-GCM es no determinista, no tienen que salir iguales los cifrados con mismos datos
        self.assertNotEqual(r1["nonce"], r2["nonce"])
        self.assertNotEqual(r1["ciphertext"], r2["ciphertext"])


class TestCifradoConNonce(unittest.TestCase):
    """encrypt_with_nonce: el nonce lo pone quien llama (en el canal, IV xor contador)."""

    def setUp(self):
        self.clave = symmetric.generate_key()
        self.texto = b"Mensaje del canal con nonce dado"
        self.aad = b"longitud y contador"
        self.nonce = os.urandom(12)

    def test_longitudes(self):
        """GCM no añade relleno: el ciphertext mide lo que el texto y el tag 16 bytes."""
        resultado = symmetric.encrypt_with_nonce(
            self.clave, self.nonce, self.texto, self.aad
        )
        self.assertEqual(len(resultado["ciphertext"]), len(self.texto))
        self.assertEqual(len(resultado["tag"]), 16)

    def test_roundtrip(self):
        """Lo que cifra encrypt_with_nonce lo descifra decrypt, y el nonce devuelto es el dado."""
        resultado = symmetric.encrypt_with_nonce(
            self.clave, self.nonce, self.texto, self.aad
        )
        # El nonce no se cambia por otro: el receptor lo va a recalcular, no lo recibe
        self.assertEqual(resultado["nonce"], self.nonce)
        claro = symmetric.decrypt(
            self.clave,
            resultado["nonce"],
            resultado["ciphertext"],
            resultado["tag"],
            self.aad,
        )
        self.assertEqual(claro, self.texto)

    def test_determinista(self):
        """Mismos clave, nonce, texto y AAD dan el mismo resultado (lo contrario de test_nonces_unicos)."""
        r1 = symmetric.encrypt_with_nonce(self.clave, self.nonce, self.texto, self.aad)
        r2 = symmetric.encrypt_with_nonce(self.clave, self.nonce, self.texto, self.aad)

        self.assertEqual(r1["ciphertext"], r2["ciphertext"])
        self.assertEqual(r1["tag"], r2["tag"])

    def test_nonce_longitud_incorrecta(self):
        """Un nonce que no mide 12 bytes se rechaza con ValueError, por arriba y por abajo."""
        # Se prueban los dos lados para que una comprobacion tipo len(nonce) < 12 no pase
        for longitud in (11, 13):
            with self.subTest(longitud=longitud), self.assertRaises(ValueError):
                symmetric.encrypt_with_nonce(
                    self.clave, os.urandom(longitud), self.texto, self.aad
                )


class TestIntegridad(unittest.TestCase):
    """Camino negativo: todo lo que se manipule debe rechazarse con InvalidTag."""

    def setUp(self):
        self.clave = symmetric.generate_key()
        self.texto = b"Hola buenas tardes"
        self.aad = b"esto son los datos asociados"
        self.resultado = symmetric.encrypt(self.clave, self.texto, self.aad)

    def _descifrar(self, nonce, ciphertext, tag, aad):
        """Helper: descifra con los valores del setUp salvo lo que cada test mute
        Sirve para centralizar la llamada a la funcion; si en un futuro se cambia
        algun parametro, con cambiarlo solo desde aqui es suficiente"""
        symmetric.decrypt(self.clave, nonce, ciphertext, tag, aad)

    def test_bitflip_ciphertext(self):
        """Cambiar UN bit del ciphertext debe provocar InvalidTag, no datos basura."""
        ct_corrupto = bytearray(self.resultado["ciphertext"])
        ct_corrupto[0] ^= 1
        with self.assertRaises(InvalidTag):
            self._descifrar(
                self.resultado["nonce"],
                bytes(ct_corrupto),
                self.resultado["tag"],
                self.aad,
            )

    def test_bitflip_tag(self):
        """Escenario negativo 3 del enunciado: solo el tag se corrompe."""
        tag_corrupto = bytearray(self.resultado["tag"])
        tag_corrupto[0] ^= 1
        with self.assertRaises(InvalidTag):
            self._descifrar(
                self.resultado["nonce"],
                self.resultado["ciphertext"],
                bytes(tag_corrupto),
                self.aad,
            )

    def test_bitflip_nonce(self):
        """Descifrar con un nonce distinto del usado al cifrar debe fallar."""
        nonce_corrupto = bytearray(self.resultado["nonce"])
        nonce_corrupto[0] ^= 1
        with self.assertRaises(InvalidTag):
            self._descifrar(
                bytes(nonce_corrupto),
                self.resultado["ciphertext"],
                self.resultado["tag"],
                self.aad,
            )

    def test_bitflip_aad(self):
        """Presentar una AAD distinta a la del cifrado debe fallar la verificación."""
        aad_mala = bytearray(self.aad)
        aad_mala[0] ^= 1
        with self.assertRaises(InvalidTag):
            self._descifrar(
                self.resultado["nonce"],
                self.resultado["ciphertext"],
                self.resultado["tag"],
                bytes(aad_mala),
            )

    def test_clave_incorrecta(self):
        """Una clave válida pero distinta también debe dar InvalidTag (no basura)."""
        otra_clave = symmetric.generate_key()
        with self.assertRaises(InvalidTag):
            symmetric.decrypt(
                otra_clave,
                self.resultado["nonce"],
                self.resultado["ciphertext"],
                self.resultado["tag"],
                self.aad,
            )


if __name__ == "__main__":
    unittest.main()
