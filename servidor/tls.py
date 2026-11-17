"""
tls.py — Certificado HTTPS autofirmado para el servidor.

¿Por qué HTTPS si ya hay cifrado de extremo a extremo?
  Los .bin ya viajan cifrados, pero HTTPS protege lo que NO es parte del
  paquete: la contraseña de LOGIN, la cookie de sesión, la lista de médicos,
  nombres de archivo y las llaves públicas que el cliente descarga (si alguien
  las cambiara en el camino, podría hacerte cifrar para él).

El certificado se genera una sola vez con la misma librería `cryptography`
(ECDSA P-256, válido 1 año) y se guarda en servidor/tls/. Al ser autofirmado,
cada cliente local muestra la huella SHA-256 la primera vez para compararla
con la que imprime el servidor, y después la deja fijada.
"""
import datetime
import ipaddress
import socket
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CARPETA_TLS = Path(__file__).resolve().parent / "tls"


def _ips_locales():
    ips = {"127.0.0.1"}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return ips


def asegurar_certificado(carpeta=CARPETA_TLS):
    """Devuelve (ruta_cert, ruta_llave, huella_sha256). Genera el par si no existe
    o si la IP local cambió (p. ej. otra red Wi-Fi)."""
    carpeta = Path(carpeta)
    carpeta.mkdir(parents=True, exist_ok=True)
    ruta_cert = carpeta / "servidor_cert.pem"
    ruta_llave = carpeta / "servidor_llave.pem"
    ips = _ips_locales()

    regenerar = not (ruta_cert.exists() and ruta_llave.exists())
    if not regenerar:
        cert = x509.load_pem_x509_certificate(ruta_cert.read_bytes())
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            ips_cert = {str(i) for i in san.get_values_for_type(x509.IPAddress)}
        except x509.ExtensionNotFound:
            ips_cert = set()
        caduca = cert.not_valid_after_utc
        regenerar = not ips.issubset(ips_cert) or caduca < datetime.datetime.now(datetime.timezone.utc)

    if regenerar:
        llave = ec.generate_private_key(ec.SECP256R1())
        nombre = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Expedientes Medicos (autofirmado)")])
        ahora = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(nombre).issuer_name(nombre)
            .public_key(llave.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(ahora - datetime.timedelta(minutes=5))
            .not_valid_after(ahora + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("localhost")] + [x509.IPAddress(ipaddress.ip_address(i)) for i in sorted(ips)]
            ), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(llave, hashes.SHA256())
        )
        ruta_llave.write_bytes(llave.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        ruta_llave.chmod(0o600)
        ruta_cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    huella = cert.fingerprint(hashes.SHA256()).hex().upper()
    huella = ":".join(huella[i:i + 2] for i in range(0, len(huella), 2))
    return ruta_cert, ruta_llave, huella
