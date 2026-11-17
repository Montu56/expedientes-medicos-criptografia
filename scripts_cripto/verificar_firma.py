"""
verificar_firma.py — PASO 5 DEL PIZARRON: VERIFICACION DE LA FIRMA.

ECDSA con la clave PÚBLICA del emisor (lógica idéntica al script original).
Garantiza: Integridad + Autenticidad + No-Repudio.
    - exit code 0 → "Firma válida"      → el documento no fue alterado.
    - exit code 1 → "Firma INVÁLIDA"    → alguien modificó el documento o la firma.

Uso (nombres fijos como el original):
    python3 verificar_firma.py
    (lee documento_descifrado.txt + firma_documento.bin + clave_publica.pem)

Uso con rutas arbitrarias:
    python3 verificar_firma.py \\
        --documento /tmp/documento_descifrado.bin \\
        --firma /tmp/firma.bin \\
        --clave-publica-ecdsa /tmp/alicia_publica_ecdsa.pem
"""
import argparse
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def verificar(ruta_documento, ruta_firma, ruta_clave_publica):
    # Leer el documento original
    with open(ruta_documento, "rb") as archivo:
        documento = archivo.read()

    # Leer la firma digital
    with open(ruta_firma, "rb") as archivo:
        firma = archivo.read()

    # Cargar la clave pública ECDSA
    with open(ruta_clave_publica, "rb") as archivo:
        clave_publica = serialization.load_pem_public_key(archivo.read())

    # Verificar la firma digital
    try:
        clave_publica.verify(firma, documento, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verifica una firma ECDSA + SHA-256.")
    parser.add_argument("--documento", default="documento_descifrado.txt")
    parser.add_argument("--firma", default="firma_documento.bin")
    parser.add_argument("--clave-publica-ecdsa", default="clave_publica.pem")
    args = parser.parse_args()

    if verificar(args.documento, args.firma, args.clave_publica_ecdsa):
        print("Firma valida: el documento no fue alterado.")
        sys.exit(0)
    else:
        print("Firma INVALIDA: el documento o la firma fueron modificados.")
        sys.exit(1)
