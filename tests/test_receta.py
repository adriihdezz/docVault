import unittest

from common.receta import canonical_json, new_receta, validate_receta
from crypto_core.asymmetric import check_sign, generate_private_public_key, sign

# Lo pruebo asi python -m unittest tests.test_receta -v


class TestNewReceta(unittest.TestCase):
    def setUp(self):
        # Se ejecuta antes de cada test: una receta nueva y valida
        # (id y fecha_emision los pone new_receta)
        self.paciente = "ana"
        self.medico = "dr_luis"
        self.serie_cert = 123
        self.medicamento = "Ibuprofeno"
        self.dosis = "600 mg"
        self.pauta = "cada 8 horas, después de comer"  # con tilde para probar UTF-8
        self.fecha_caducidad = (
            "2099-12-31T00:00:00+00:00"  # muy en el futuro y con zona
        )
        self.receta = new_receta(
            self.paciente,
            self.medico,
            self.serie_cert,
            self.medicamento,
            self.dosis,
            self.pauta,
            self.fecha_caducidad,
        )

    # new_receta crea una receta que pasa validate_receta sin lanzar nada
    def test_receta_valida(self):
        validate_receta(self.receta)

    # Dos recetas seguidas tienen id distinto
    def test_id_distinto(self):
        receta_1 = self.receta
        receta_2 = new_receta(
            self.paciente,
            self.medico,
            self.serie_cert,
            self.medicamento,
            self.dosis,
            self.pauta,
            self.fecha_caducidad,
        )
        self.assertNotEqual(receta_1["id"], receta_2["id"])


class TestValidateReceta(unittest.TestCase):
    def setUp(self):
        # Se ejecuta antes de cada test: una receta nueva y valida
        # (id y fecha_emision los pone new_receta)
        self.paciente = "ana"
        self.medico = "dr_luis"
        self.serie_cert = 123
        self.medicamento = "Ibuprofeno"
        self.dosis = "600 mg"
        self.pauta = "cada 8 horas, después de comer"  # con tilde para probar UTF-8
        self.fecha_caducidad = (
            "2099-12-31T00:00:00+00:00"  # muy en el futuro y con zona
        )
        self.receta = new_receta(
            self.paciente,
            self.medico,
            self.serie_cert,
            self.medicamento,
            self.dosis,
            self.pauta,
            self.fecha_caducidad,
        )

    # Si falta un campo da ValueError
    def test_falta_campo(self):
        del self.receta["pauta"]
        with self.assertRaises(ValueError):
            validate_receta(self.receta)

    # Si sobra un campo da ValueError
    def test_sobra_campo(self):
        self.receta["nuevo_campo"] = "djsjjsjsjd"
        with self.assertRaises(ValueError):
            validate_receta(self.receta)

    # Si la caducidad es anterior a la emision da ValueError
    def test_caducidad_anterior(self):
        fecha_caducidad = "2000-12-31T00:00:00+00:00"
        self.receta["fecha_caducidad"] = fecha_caducidad
        with self.assertRaises(ValueError):
            validate_receta(self.receta)

    # Si una fecha no se puede leer como ISO da ValueError
    def test_fecha_ilegible(self):
        fecha_caducidad = "2099/12/31T00:00:00+00:00"
        self.receta["fecha_caducidad"] = fecha_caducidad
        with self.assertRaises(ValueError):
            validate_receta(self.receta)

    # Si una fecha no lleva zona horaria da ValueError
    def test_fecha_sin_zona(self):
        fecha_caducidad = "2099-12-31T00:00:00"
        self.receta["fecha_caducidad"] = fecha_caducidad
        with self.assertRaises(ValueError):
            validate_receta(self.receta)


class TestCanonicalJson(unittest.TestCase):
    def setUp(self):
        # Se ejecuta antes de cada test: una receta nueva y valida
        # (id y fecha_emision los pone new_receta)
        self.paciente = "ana"
        self.medico = "dr_luis"
        self.serie_cert = 123
        self.medicamento = "Ibuprofeno"
        self.dosis = "600 mg"
        self.pauta = "cada 8 horas, después de comer"  # con tilde para probar UTF-8
        self.fecha_caducidad = (
            "2099-12-31T00:00:00+00:00"  # muy en el futuro y con zona
        )
        self.receta = new_receta(
            self.paciente,
            self.medico,
            self.serie_cert,
            self.medicamento,
            self.dosis,
            self.pauta,
            self.fecha_caducidad,
        )

    # La misma receta con las claves en otro orden da los mismos bytes
    def test_mismos_bytes_en_distinto_orden(self):
        # Mismas claves y mismos valores, pero metidas al reves
        receta_al_reves = dict(reversed(list(self.receta.items())))
        # Compruebo que de verdad el orden es distinto
        self.assertNotEqual(list(self.receta), list(receta_al_reves))
        self.assertEqual(canonical_json(self.receta), canonical_json(receta_al_reves))


class TestRecetaFirmada(unittest.TestCase):
    """(Revision cruzada de Adrián) Test negativo nuevo: lo que protege la
    firma son los bytes canonicos. Es la prueba negativa 2 del plan (receta
    con la dosis cambiada tras firmarla, por ejemplo por un servidor o una
    base de datos comprometidos) en su nivel mas pequeno, sin servidor."""

    def setUp(self):
        # El medico genera su par de claves y firma los bytes canonicos,
        # como hara client/doctor.py el dia 10
        self.clave_privada, self.clave_publica = generate_private_public_key()
        self.receta = new_receta(
            "ana",
            "dr_luis",
            123,
            "Ibuprofeno",
            "1 comprimido",
            "cada 8 horas, despues de comer",
            "2099-12-31T00:00:00+00:00",
        )
        self.firma = sign(self.clave_privada, canonical_json(self.receta))

    # Si alguien cambia la dosis despues de firmar, la firma deja de valer
    def test_dosis_cambiada_tras_firmar(self):
        # Control: sin tocar nada, la firma verifica sobre los bytes originales
        self.assertTrue(
            check_sign(self.clave_publica, canonical_json(self.receta), self.firma)
        )

        # Ataque: cambio minimo y verosimil de camino a la farmacia
        self.receta["dosis"] = "10 comprimidos"

        # Ojo: la receta manipulada sigue siendo perfectamente valida como
        # forma (JSON, campos, fechas en orden)...
        validate_receta(self.receta)

        # ...pero los bytes canonicos ya no son los que el medico firmo:
        # la firma no verifica y hay que rechazar la receta
        self.assertFalse(
            check_sign(self.clave_publica, canonical_json(self.receta), self.firma)
        )


if __name__ == "__main__":
    unittest.main()
