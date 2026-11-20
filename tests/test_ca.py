import base64
import os
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from ca.ca import emitir_certificado, init_ca
from crypto_core import certificates
from crypto_core.asymmetric import generate_private_public_key

# Parametros bajos SOLO para los tests de Argon2id, para que no tarden
# La CLI de ca.py (lo que se ejecuta de verdad) usa siempre los por defecto
PARAMS_TEST = {"iterations": 1, "memory_cost": 1024, "lanes": 1}

# Lo pruebo asi python -m unittest tests.test_ca -v


class TestCA(unittest.TestCase):
    def setUp(self):
        # Carpeta temporal que hace de ca/data/, se borra sola al acabar
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.frase = "frase de paso de la ca"
        self.keystore = os.path.join(carpeta.name, "ca_keystore.json")
        self.cert_ca = os.path.join(carpeta.name, "ca_cert.pem")

        # Cada test empieza con la CA ya montada
        self.assertTrue(init_ca(self.keystore, self.cert_ca, self.frase, **PARAMS_TEST))

        # Y un medico con su CSR guardada en un fichero, como la trae de verdad
        self.medico_key, _ = generate_private_public_key()
        self.csr = certificates.create_csr(self.medico_key, "Dr. Garcia", "28/12345")
        self.csr_pem = os.path.join(carpeta.name, "garcia_csr.pem")
        with open(self.csr_pem, "wb") as f:
            f.write(certificates.to_pem(self.csr))
        self.salida = os.path.join(carpeta.name, "garcia_cert.pem")

    def _emitir(self, confirmar=None, frase=None, csr_pem=None):
        return emitir_certificado(
            csr_pem or self.csr_pem,
            self.salida,
            self.keystore,
            self.cert_ca,
            frase or self.frase,
            confirmar=confirmar,
            **PARAMS_TEST,
        )

    # --- Positivos: lo que debe funcionar ---

    # init crea el keystore cifrado y el certificado publico de la CA
    def test_init_crea_los_ficheros(self):
        self.assertTrue(os.path.exists(self.keystore))
        self.assertTrue(os.path.exists(self.cert_ca))

        with open(self.cert_ca, "rb") as f:
            ca_cert = certificates.certificate_from_pem(f.read())
        self.assertEqual(certificates.get_nombre(ca_cert), "DocVault CA")
        self.assertTrue(
            ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        )

    # Flujo completo: la CA emite y el certificado del medico verifica
    # contra el certificado de la CA (el ancla de trust/)
    def test_emitir_certificado_valido(self):
        ok, motivo = self._emitir()
        self.assertTrue(ok, motivo)

        with open(self.salida, "rb") as f:
            cert = certificates.certificate_from_pem(f.read())
        with open(self.cert_ca, "rb") as f:
            ca_cert = certificates.certificate_from_pem(f.read())

        # No lanza nada = valido
        certificates.verify_certificate(cert, ca_cert)
        self.assertEqual(certificates.get_nombre(cert), "Dr. Garcia")
        self.assertEqual(certificates.get_colegiado(cert), "28/12345")

    # El operador recibe la CSR por el callback: los datos que ve son los
    # de verdad, los que acaba firmando la CA
    def test_el_operador_ve_los_datos_de_la_csr(self):
        vistos = {}

        def confirmar(csr):
            vistos["nombre"] = certificates.get_nombre(csr)
            vistos["colegiado"] = certificates.get_colegiado(csr)
            return True

        ok, _ = self._emitir(confirmar=confirmar)
        self.assertTrue(ok)
        self.assertEqual(vistos["nombre"], "Dr. Garcia")
        self.assertEqual(vistos["colegiado"], "28/12345")

    # --- Negativos ---

    # init no pisa una CA existente: regenerarla invalidaria a todos los
    # medicos ya emitidos
    def test_init_no_pisa_la_ca(self):
        ok = init_ca(self.keystore, self.cert_ca, self.frase, **PARAMS_TEST)
        self.assertFalse(ok)

    # Frase de paso de la CA equivocada: no se puede abrir su keystore
    def test_emitir_frase_mala(self):
        ok, motivo = self._emitir(frase="equivocada")
        self.assertFalse(ok)
        self.assertEqual(motivo, "frase de paso de la CA incorrecta")
        self.assertFalse(os.path.exists(self.salida))

    # CSR alterada despues de firmarla: la CA lo detecta y no emite
    # (reconstruyo el PEM a mano a partir del DER manipulado)
    def test_emitir_csr_alterada(self):
        csr_der = self.csr.public_bytes(Encoding.DER)
        csr_der_manipulado = csr_der.replace(b"28/12345", b"28/99999", 1)
        self.assertNotEqual(csr_der, csr_der_manipulado)

        # DER manipulado -> PEM manipulado, con sus cabeceras y lineas de 64
        b64 = base64.b64encode(csr_der_manipulado).decode("ascii")
        lineas = [b64[i : i + 64] for i in range(0, len(b64), 64)]
        pem_falso = (
            "-----BEGIN CERTIFICATE REQUEST-----\n"
            + "\n".join(lineas)
            + "\n-----END CERTIFICATE REQUEST-----\n"
        ).encode()

        csr_pem_falso = self.keystore + "_csr_falsa.pem"
        with open(csr_pem_falso, "wb") as f:
            f.write(pem_falso)

        ok, motivo = self._emitir(csr_pem=csr_pem_falso)
        self.assertFalse(ok)
        self.assertIn("alterada", motivo)
        self.assertFalse(os.path.exists(self.salida))

    # El fichero de la CSR no existe: mensaje claro de donde esta el problema
    def test_emitir_csr_inexistente(self):
        ok, motivo = self._emitir(csr_pem="no_existe_csr.pem")
        self.assertFalse(ok)
        self.assertIn("no existe", motivo)
        self.assertFalse(os.path.exists(self.salida))

    # El operador mira el DNI y dice que no: no se emite nada
    def test_emitir_operador_cancela(self):
        ok, motivo = self._emitir(confirmar=lambda csr: False)
        self.assertFalse(ok)
        self.assertEqual(motivo, "cancelado por el operador: no coincide con los documentos")
        self.assertFalse(os.path.exists(self.salida))


if __name__ == "__main__":
    unittest.main()
