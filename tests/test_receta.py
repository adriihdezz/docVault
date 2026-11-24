import unittest

from common.receta import canonical_json, new_receta, validate_receta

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


if __name__ == "__main__":
    unittest.main()
