"""
cifrar_documento.py — PASO 2 DEL PIZARRON: CIFRADO DEL DOCUMENTO.

AES-256-CBC con PKCS7 e IV aleatorio (lógica idéntica al script original).
Garantiza: Confidencialidad.
La K_AES generada aquí ({0,1}* del pizarrón) se protegerá después con RSA-OAEP.

Uso (nombres fijos como el original):
    python3 cifrar_documento.py
    (lee  documento.txt
     escribe documento_cifrado.bin + clave_aes.key)

Uso con rutas arbitrarias:
    python3 cifrar_documento.py \\
        --documento /tmp/exp_123.pdf \\
        --salida-cifrado /tmp/documento_cifrado.bin \\
        --salida-clave /tmp/clave_aes.key
"""
import argparse
import os

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def cifrar(ruta_documento, ruta_salida_cifrado, ruta_salida_clave):
    # 1. Leer el documento original
    with open(ruta_documento, "rb") as archivo:
        documento = archivo.read()

    # 2. Generar una llave AES de 256 bits
    clave_aes = os.urandom(32)

    # 3. Generar un IV aleatorio de 128 bits
    iv = os.urandom(16)

    # 4. Aplicar padding PKCS7
    padder = padding.PKCS7(128).padder()
    documento_padded = padder.update(documento) + padder.finalize()

    # 5. Cifrar el documento con AES-CBC
    cipher = Cipher(algorithms.AES(clave_aes), modes.CBC(iv))
    encryptor = cipher.encryptor()
    documento_cifrado = encryptor.update(documento_padded) + encryptor.finalize()

    # 6. Guardar IV + documento cifrado
    with open(ruta_salida_cifrado, "wb") as archivo:
        archivo.write(iv + documento_cifrado)

    # 7. Guardar la llave AES
    with open(ruta_salida_clave, "wb") as archivo:
        archivo.write(clave_aes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cifra un documento con AES-256-CBC.")
    parser.add_argument("--documento", default="documento.txt")
    parser.add_argument("--salida-cifrado", default="documento_cifrado.bin")
    parser.add_argument("--salida-clave", default="clave_aes.key")
    args = parser.parse_args()
    cifrar(args.documento, args.salida_cifrado, args.salida_clave)
    print("Documento cifrado correctamente con AES-256-CBC.")
    print(f"Archivo generado: {args.salida_cifrado}")
    print(f"Llave AES guardada en: {args.salida_clave}")
