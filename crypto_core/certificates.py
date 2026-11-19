from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID


# ==================== CSR del medico (solicitud de certificado) ====================


# Crea la solicitud que el medico lleva a la CA, firmada con su clave privada
# (firmarla demuestra que tiene la privada que va dentro de la CSR)
def create_csr(
    private_key: ec.EllipticCurvePrivateKey, nombre: str, colegiado: str
) -> x509.CertificateSigningRequest:
    # El nombre va en commonName y el colegiado en serialNumber del sujeto
    # (decision 11: es el campo estandar para el identificador del titular,
    # igual que la FNMT pone ahi el DNI en los DNI electronicos). No confundir
    # con el numero de serie del certificado, que es otro dato
    sujeto = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, nombre),
            x509.NameAttribute(NameOID.SERIAL_NUMBER, colegiado),
        ]
    )

    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(sujeto)
        .sign(private_key, hashes.SHA256())
    )


# Comprueba la firma de la CSR: lo primero que hara la CA al recibir el fichero
def verify_csr(csr: x509.CertificateSigningRequest) -> bool:
    return csr.is_signature_valid


# ==================== Certificado autofirmado de la CA ====================


# La CA se emite a si misma un certificado con 10 anos de validez (emisor = sujeto)
def create_ca_certificate(
    ca_private_key: ec.EllipticCurvePrivateKey, nombre: str = "DocVault CA", dias: int = 3650
) -> x509.Certificate:
    sujeto = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nombre)])

    # datetime con zona horaria, si no la libreria se queja de fechas ambiguas
    ahora = datetime.now(timezone.utc)

    return (
        x509.CertificateBuilder()
        # Autofirmado: la CA es su propio emisor
        .subject_name(sujeto)
        .issuer_name(sujeto)
        .public_key(ca_private_key.public_key())
        # Numero de serie aleatorio de 128 bits de la CA
        .serial_number(x509.random_serial_number())
        .not_valid_before(ahora)
        .not_valid_after(ahora + timedelta(days=dias))
        # Sin ca=True el certificado no vale como CA. path_length=0: esta CA
        # solo firma certificados de medico, nunca otras CA intermedias
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_private_key, hashes.SHA256())
    )


# ==================== Serializacion PEM (ficheros y trust/) ====================


# Pasa una CSR o un certificado a PEM (el formato texto de los ficheros .pem)
def to_pem(obj) -> bytes:
    return obj.public_bytes(Encoding.PEM)


def csr_from_pem(data: bytes) -> x509.CertificateSigningRequest:
    return x509.load_pem_x509_csr(data)


def certificate_from_pem(data: bytes) -> x509.Certificate:
    return x509.load_pem_x509_certificate(data)


# ==================== Lectura de datos del sujeto ====================


# Valen para CSR y para certificados: los dos exponen .subject
def get_nombre(cert_o_csr) -> str:
    atributos = cert_o_csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return atributos[0].value


def get_colegiado(cert_o_csr) -> str:
    atributos = cert_o_csr.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    return atributos[0].value
