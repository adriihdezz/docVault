import unittest
from datetime import timedelta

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


if __name__ == "__main__":
    unittest.main()
