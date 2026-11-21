from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID


class CertificateError(Exception):
    """Error al emitir o verificar un certificado: el mensaje lleva el motivo."""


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


# ==================== Emision del certificado del medico ====================


# La CA comprueba la CSR y emite el certificado del medico (2 anos por defecto)
def issue_certificate(
    csr: x509.CertificateSigningRequest,
    ca_cert: x509.Certificate,
    ca_private_key: ec.EllipticCurvePrivateKey,
    dias: int = 730,
) -> x509.Certificate:
    # Antes de emitir, la firma de la CSR tiene que verificar: si alguien la
    # ha alterado (por ejemplo el colegiado), la CA no emite
    if not verify_csr(csr):
        raise CertificateError("firma de la CSR no valida: la CA no emite")

    ahora = datetime.now(timezone.utc)

    return (
        x509.CertificateBuilder()
        # El sujeto se copia tal cual de la CSR (nombre y colegiado): copiar
        # exacto evita errores de transcripcion
        .subject_name(csr.subject)
        # El emisor es la CA, no el propio medico
        .issuer_name(ca_cert.subject)
        # La clave publica es la de la CSR, la que va con la privada del medico
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(ahora)
        .not_valid_after(ahora + timedelta(days=dias))
        .sign(ca_private_key, hashes.SHA256())
    )


# ==================== Verificacion de certificados ====================


# Comprueba que el certificado lo firmo la CA dada y que esta en vigor en now.
# Si todo esta bien no devuelve nada; si falla, CertificateError con el motivo.
# El parametro now permite elegir la fecha: el servidor verifica con la actual
# y el farmaceutico con la fecha de emision de la receta (decision 15)
def verify_certificate(
    cert: x509.Certificate, ca_cert: x509.Certificate, now: datetime | None = None
) -> None:
    if now is None:
        now = datetime.now(timezone.utc)

    # Una fecha sin zona horaria no se puede comparar con las del certificado (UTC)
    if now.tzinfo is None:
        raise CertificateError("fecha sin zona horaria")

    # 1. El emisor del certificado tiene que ser la CA que se nos da
    if cert.issuer != ca_cert.subject:
        raise CertificateError("emisor desconocido")

    # 2. Y la firma tiene que ser de verdad de la CA (no de otro que use su nombre)
    try:
        cert.verify_directly_issued_by(ca_cert)
    except (InvalidSignature, ValueError):
        raise CertificateError("firma no válida")

    # 3 y 4. Vigencia en la fecha que toca
    if now > cert.not_valid_after_utc:
        raise CertificateError("caducado")
    if now < cert.not_valid_before_utc:
        raise CertificateError("aún no válido")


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
