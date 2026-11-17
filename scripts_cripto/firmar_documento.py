"""
firmar_documento.py — PASO 1 DEL PIZARRON: FIRMA DEL DOCUMENTO.

ECDSA P-256 + SHA-256 (lógica idéntica al script original del profesor).
Garantiza: Integridad + Autenticidad + No-Repudio.

Uso (nombres fijos como el original):
    python3 firmar_documento.py
    (lee  documento.txt + clave_privada.pem,
     escribe firma_documento.bin)

Uso con rutas arbitrarias (para el backend web):
    python3 firmar_documento.py \\
        --documento /tmp/exp_123.pdf \\
        --clave-privada /tmp/alicia_privada_ecdsa.pem \\
        --password-stdin \\
        --salida /tmp/firma.bin
"""
import argparse
import sys
from getpass import getpass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def firmar(ruta_documento, ruta_clave_privada, password, ruta_salida):
    # 1. Leer el documento original
    with open(ruta_documento, "rb") as archivo:
        documento = archivo.read()

    # 2. Cargar la clave privada ECDSA
    with open(ruta_clave_privada, "rb") as archivo:
        clave_privada = serialization.load_pem_private_key(
            archivo.read(),
            password=password.encode("utf-8"),
        )

    # 3. Firmar el documento con ECDSA y SHA-256
    firma = clave_privada.sign(
        documento,
        ec.ECDSA(hashes.SHA256()),
    )

    # 4. Guardar la firma digital
    with open(ruta_salida, "wb") as archivo:
        archivo.write(firma)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Firma un documento con ECDSA P-256 + SHA-256.")
    parser.add_argument("--documento", default="documento.txt")
    parser.add_argument("--clave-privada", default="clave_privada.pem")
    parser.add_argument("--salida", default="firma_documento.bin")
    parser.add_argument("--password-stdin", action="store_true",
                        help="Lee la contraseña por stdin (sin eco interactivo). Para el backend web.")
    args = parser.parse_args()

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass("Contraseña de la clave privada: ")

    try:
        firmar(args.documento, args.clave_privada, password, args.salida)
    except ValueError as e:
        # Contraseña incorrecta o PEM corrupto
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    print("Documento firmado correctamente con ECDSA.")
    print(f"Firma guardada en {args.salida}")
