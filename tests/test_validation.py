import unittest

from common.validation import check_password_policy, check_username

# Lo pruebo asi python -m unittest tests.test_validation -v


class TestPasswordPolicy(unittest.TestCase):
    def test_valida(self):
        self.assertEqual(check_password_policy("Contrasena123"), [])

    def test_exactamente_12_caracteres(self):
        self.assertEqual(check_password_policy("Abcdefghij12"), [])

    def test_corta(self):
        errores = check_password_policy("Abcdefghi12")  # 11 caracteres
        self.assertEqual(len(errores), 1)
        self.assertIn("12", errores[0])

    def test_sin_mayuscula(self):
        errores = check_password_policy("contrasena123")
        self.assertEqual(len(errores), 1)
        self.assertIn("mayuscula", errores[0])

    def test_sin_minuscula(self):
        errores = check_password_policy("CONTRASENA123")
        self.assertEqual(len(errores), 1)
        self.assertIn("minuscula", errores[0])

    def test_sin_digito(self):
        errores = check_password_policy("ContrasenaLarga")
        self.assertEqual(len(errores), 1)
        self.assertIn("digito", errores[0])

    def test_superindice_no_cuenta_como_digito(self):
        errores = check_password_policy("ContrasenaLarga²")
        self.assertEqual(len(errores), 1)
        self.assertIn("digito", errores[0])

    def test_vacia_incumple_todo(self):
        self.assertEqual(len(check_password_policy("")), 4)

    def test_no_es_texto(self):
        self.assertNotEqual(check_password_policy(None), [])
        self.assertNotEqual(check_password_policy(b"Contrasena123"), [])


class TestUsername(unittest.TestCase):
    def test_validos(self):
        for nombre in ("ana", "pablo_93", "a" * 32, "___"):
            with self.subTest(nombre=nombre):
                self.assertTrue(check_username(nombre))

    def test_longitud(self):
        self.assertFalse(check_username("ab"))
        self.assertFalse(check_username("a" * 33))
        self.assertFalse(check_username(""))

    def test_caracteres_no_permitidos(self):
        for nombre in ("Pablo", "pablo.garcia", "pablo garcia", "pabló",
                       "ana-maria", "' OR 1=1 --", "ana;drop"):
            with self.subTest(nombre=nombre):
                self.assertFalse(check_username(nombre))

    def test_salto_de_linea_final(self):
        # Con re.match y '$' esto pasaria; con fullmatch no
        self.assertFalse(check_username("pablo\n"))

    def test_no_es_texto(self):
        self.assertFalse(check_username(None))
        self.assertFalse(check_username(b"pablo"))


if __name__ == "__main__":
    unittest.main()
