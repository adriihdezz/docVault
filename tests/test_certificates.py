import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from crypto_core import certificates
from crypto_core.asymmetric import generate_private_public_key

# Lo pruebo asi python -m unittest tests.test_certificates -v


class TestCSR(unittest.TestCase):
    def setUp(self):
        # El medico genera su par de claves y crea su solicitud
        self.private_key, _ = generate_private_public_key()
        self.nombre = "Dr. Garcia"
        self.colegiado = "28/12345"
        self.csr = certificates.create_csr(
            self.private_key, self.nombre, self.colegiado
        )

    # --- Positivos: lo que debe funcionar ---

    # La CSR sale bien firmada: la CA puede comprobar la firma y saber que el
    # solicitante tiene la clave privada
    def test_csr_valida(self):
        self.assertTrue(certificates.verify_csr(self.csr))

    # El nombre va en commonName y el colegiado en serialNumber del sujeto
    def test_get_nombre_y_colegiado(self):
        self.assertEqual(certificates.get_nombre(self.csr), self.nombre)
        self.assertEqual(certificates.get_colegiado(self.csr), self.colegiado)

    # Ida y vuelta por PEM: la CSR se guarda en un fichero para llevarla a la CA
    def test_pem_ida_y_vuelta(self):
        pem = certificates.to_pem(self.csr)
        csr_cargada = certificates.csr_from_pem(pem)

        self.assertEqual(csr_cargada, self.csr)
        self.assertTrue(certificates.verify_csr(csr_cargada))
        self.assertEqual(certificates.get_colegiado(csr_cargada), self.colegiado)

    # --- Negativos ---

    # Un atacante cambia el colegiado en la CSR despues de firmarla (por ejemplo
    # para que la CA emita el certificado a nombre de otro colegiado). Cambio el
    # texto en los bytes DER ya firmados, con la misma longitud para que la
    # estructura siga siendo valida y solo falle la firma: la firma del medico
    # cubre TODO el sujeto, asi que la CA tiene que rechazarla
    def test_csr_colegiado_cambiado(self):
        csr_der = self.csr.public_bytes(Encoding.DER)

        # Mismo tamano de texto, otro colegiado: los DER no se rompen
        colegiado_falso = b"28/99999"
        csr_der_manipulado = csr_der.replace(
            self.colegiado.encode(), colegiado_falso, 1
        )
        self.assertNotEqual(csr_der, csr_der_manipulado)

        csr_falsa = x509.load_der_x509_csr(csr_der_manipulado)

        # El colegiado si que ha cambiado dentro...
        self.assertEqual(certificates.get_colegiado(csr_falsa), "28/99999")

        # ...pero la firma ya no vale: la CA no puede emitir con esta CSR
        self.assertFalse(certificates.verify_csr(csr_falsa))

    # Caso invalido (firma de la CSR cambiada, los datos siguen igual)
    def test_csr_firma_cambiada(self):
        # Paso la CSR a bytes DER, la firma va al final
        csr_der = bytearray(self.csr.public_bytes(Encoding.DER))
        self.assertTrue(csr_der.endswith(self.csr.signature))

        # Cambio el ultimo bit (de la firma) y la vuelvo a cargar
        csr_der[-1] ^= 0x01
        csr_falsa = x509.load_der_x509_csr(bytes(csr_der))

        # El sujeto no ha cambiado, pero la firma ya no vale
        self.assertEqual(csr_falsa.subject, self.csr.subject)
        self.assertFalse(certificates.verify_csr(csr_falsa))


class TestCertificateCA(unittest.TestCase):
    def setUp(self):
        # La CA genera su par de claves y su certificado autofirmado
        self.ca_private_key, _ = generate_private_public_key()
        self.cert = certificates.create_ca_certificate(self.ca_private_key)

    # --- Positivos: lo que debe funcionar ---

    # Autofirmado: el emisor y el sujeto son la misma CA
    def test_autofirmado(self):
        self.assertEqual(self.cert.issuer, self.cert.subject)
        self.assertEqual(certificates.get_nombre(self.cert), "DocVault CA")

    # Tiene BasicConstraints con ca=True y marcada como critica: sin esto no
    # valdria como CA
    def test_ca_true(self):
        extension = self.cert.extensions.get_extension_for_class(x509.BasicConstraints)
        self.assertTrue(extension.value.ca)
        self.assertTrue(extension.critical)

    # La firma del certificado verifica con su propia clave publica
    # (verify_directly_issued_by lanza excepcion si la firma no cuadra)
    def test_firma_valida(self):
        self.cert.verify_directly_issued_by(self.cert)

    # Vale 3650 dias (10 anos), ni uno mas ni uno menos
    def test_validez(self):
        vida = self.cert.not_valid_after_utc - self.cert.not_valid_before_utc
        self.assertEqual(vida, timedelta(days=3650))
        # y es futura: todavia esta en vigor ahora mismo
        self.assertGreater(self.cert.not_valid_after_utc, self.cert.not_valid_before_utc)

    # Ida y vuelta por PEM: el certificado se copia a trust/ como .pem
    def test_pem_ida_y_vuelta(self):
        pem = certificates.to_pem(self.cert)
        cert_cargado = certificates.certificate_from_pem(pem)

        self.assertEqual(cert_cargado, self.cert)
        self.assertEqual(certificates.get_nombre(cert_cargado), "DocVault CA")
        cert_cargado.verify_directly_issued_by(cert_cargado)


class TestEmisionVerificacion(unittest.TestCase):
    # Emision del certificado del medico y verificacion contra la CA (§2.3, §2.7)

    def setUp(self):
        # La CA de verdad
        self.ca_private_key, _ = generate_private_public_key()
        self.ca_cert = certificates.create_ca_certificate(self.ca_private_key)

        # El medico: claves, CSR y certificado ya emitido por la CA
        self.medico_key, _ = generate_private_public_key()
        self.csr = certificates.create_csr(self.medico_key, "Dr. Garcia", "28/12345")
        self.cert = certificates.issue_certificate(
            self.csr, self.ca_cert, self.ca_private_key
        )

    # --- Positivos: lo que debe funcionar ---

    # El certificado copia el sujeto de la CSR, lleva la clave publica del
    # medico y como emisor la CA (no el mismo)
    def test_emitir_copia_los_datos(self):
        self.assertEqual(certificates.get_nombre(self.cert), "Dr. Garcia")
        self.assertEqual(certificates.get_colegiado(self.cert), "28/12345")
        self.assertEqual(self.cert.issuer, self.ca_cert.subject)
        self.assertEqual(
            self.cert.public_key().public_numbers(),
            self.medico_key.public_key().public_numbers(),
        )

    # Vale 2 anos (730 dias), como dice el plan
    def test_validez_dos_anos(self):
        vida = self.cert.not_valid_after_utc - self.cert.not_valid_before_utc
        self.assertEqual(vida, timedelta(days=730))

    # Verificar un certificado bueno no lanza nada
    def test_verificar_valido(self):
        certificates.verify_certificate(self.cert, self.ca_cert)

    # Cada certificado lleva un numero de serie aleatorio: dos emisiones de la
    # misma CSR nunca coinciden
    def test_series_distintas(self):
        otro_cert = certificates.issue_certificate(
            self.csr, self.ca_cert, self.ca_private_key
        )
        self.assertNotEqual(self.cert.serial_number, otro_cert.serial_number)

    # --- Negativos: los cuatro motivos del error y CSR alterada ---

    # El farmaceutico (o el servidor) no confia en certificados que no emite
    # la CA de trust/. Aqui el medico se autofirma
    def test_autofirmado_por_el_medico(self):
        cert_autofirmado = certificates.create_ca_certificate(
            self.medico_key, nombre="Dr. Garcia"
        )
        with self.assertRaises(certificates.CertificateError) as contexto:
            certificates.verify_certificate(cert_autofirmado, self.ca_cert)
        self.assertEqual(str(contexto.exception), "emisor desconocido")

    # Certificado emitido por OTRA CA: mismo rechazo
    def test_certificado_de_otra_ca(self):
        otra_ca_key, _ = generate_private_public_key()
        otra_ca_cert = certificates.create_ca_certificate(otra_ca_key, "Otra CA")
        cert_otra = certificates.issue_certificate(
            self.csr, otra_ca_cert, otra_ca_key
        )
        with self.assertRaises(certificates.CertificateError) as contexto:
            certificates.verify_certificate(cert_otra, self.ca_cert)
        self.assertEqual(str(contexto.exception), "emisor desconocido")

    # Una CA impostora con el MISMO nombre que la de verdad: el emisor cuadra,
    # pero la firma no la hizo la clave de la CA buena
    def test_ca_impostora_mismo_nombre(self):
        impostor_key, _ = generate_private_public_key()
        impostor_ca_cert = certificates.create_ca_certificate(impostor_key)
        cert_impostor = certificates.issue_certificate(
            self.csr, impostor_ca_cert, impostor_key
        )
        with self.assertRaises(certificates.CertificateError) as contexto:
            certificates.verify_certificate(cert_impostor, self.ca_cert)
        self.assertEqual(str(contexto.exception), "firma no válida")

    # Con now posterior al final de la validez: caducado. El farmaceutico
    # verifica en la fecha de emision de la receta, no siempre en la actual
    def test_caducado(self):
        cert_corto = certificates.issue_certificate(
            self.csr, self.ca_cert, self.ca_private_key, dias=1
        )
        futuro = datetime.now(timezone.utc) + timedelta(days=2)
        with self.assertRaises(certificates.CertificateError) as contexto:
            certificates.verify_certificate(cert_corto, self.ca_cert, now=futuro)
        self.assertEqual(str(contexto.exception), "caducado")

    # Con now anterior al comienzo de la validez: aun no valido
    def test_aun_no_valido(self):
        ayer = datetime.now(timezone.utc) - timedelta(days=1)
        with self.assertRaises(certificates.CertificateError) as contexto:
            certificates.verify_certificate(self.cert, self.ca_cert, now=ayer)
        self.assertEqual(str(contexto.exception), "aún no válido")

    # CSR alterada despues de firmarla: la CA comprueba la firma y no emite
    def test_csr_alterada_no_emite(self):
        csr_der = self.csr.public_bytes(Encoding.DER)
        csr_manipulada = x509.load_der_x509_csr(
            csr_der.replace(b"28/12345", b"28/99999", 1)
        )
        with self.assertRaises(certificates.CertificateError):
            certificates.issue_certificate(
                csr_manipulada, self.ca_cert, self.ca_private_key
            )

    # Caso invalido (fecha sin zona horaria, tiene que dar CertificateError y no TypeError)
    def test_now_sin_zona_horaria(self):
        # Fecha dentro de la validez pero sin tzinfo, como si viniera mal parseada del JSON
        dentro_de_un_mes = datetime.now() + timedelta(days=30)
        self.assertIsNone(dentro_de_un_mes.tzinfo)

        with self.assertRaises(certificates.CertificateError) as contexto:
            certificates.verify_certificate(
                self.cert, self.ca_cert, now=dentro_de_un_mes
            )
        self.assertEqual(str(contexto.exception), "fecha sin zona horaria")


if __name__ == "__main__":
    unittest.main()
