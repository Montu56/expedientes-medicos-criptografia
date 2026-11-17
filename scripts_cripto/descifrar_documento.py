"""
descifrar_documento.py — PASO 4 DEL PIZARRON: RECUPERAR DOCUMENTO EN RECEPTOR.

Dos sub-pasos (lógica idéntica al script original):
  (a) RSA-OAEP recupera la K_AES con la clave PRIVADA RSA del receptor
      → esto es lo que el pizarrón dibuja como la "flecha de regreso" desde
         K_AES cifrada hacia K_AES.
  (b) AES-256-CBC descifra el documento y quita el padding PKCS7
      → el documento original aparece de nuevo.

Uso (nombres fijos como el original):
    python3 descifrar_documento.py
    (lee  documento_cifrado.bin + clave_aes_envuelta.bin + rsa_privada.pem
     escribe documento_descifrado.txt)

Uso con rutas arbitrarias (para el backend web):
    python3 descifrar_documento.py \\
        --documento-cifrado /tmp/documento_cifrado.bin \\
        --clave-aes-envuelta /tmp/clave_aes_envuelta.bin \\
        --clave-privada-rsa /tmp/bruno_privada_rsa.pem \\
        --password-stdin \\
        --salida /tmp/documento_descifrado.bin
"""
import argparse
import sys
from getpass import getpass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def descifrar(ruta_documento_cifrado, ruta_clave_envuelta, ruta_clave_privada, password, ruta_salida):
    # 1. Cargar la clave privada RSA
    with open(ruta_clave_privada, "rb") as archivo:
        clave_privada_rsa = serialization.load_pem_private_key(
            archivo.read(),
            password=password.encode("utf-8"),
        )

    # 2. Leer la llave AES protegida
    with open(ruta_clave_envuelta, "rb") as archivo:
        clave_aes_envuelta = archivo.read()

    # 3. Recuperar la llave AES mediante RSA-OAEP
    clave_aes = clave_privada_rsa.decrypt(
        clave_aes_envuelta,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # 4. Leer el documento cifrado
    with open(ruta_documento_cifrado, "rb") as archivo:
        datos = archivo.read()

    # Los primeros 16 bytes corresponden al IV
    iv = datos[:16]
    documento_cifrado = datos[16:]

    # 5. Descifrar mediante AES-256-CBC
    cipher = Cipher(algorithms.AES(clave_aes), modes.CBC(iv))
    decryptor = cipher.decryptor()
    documento_padded = decryptor.update(documento_cifrado) + decryptor.finalize()

    # 6. Eliminar el padding PKCS7
    unpadder = sym_padding.PKCS7(128).unpadder()
    documento_original = unpadder.update(documento_padded) + unpadder.finalize()

    # 7. Guardar el documento recuperado
    with open(ruta_salida, "wb") as archivo:
        archivo.write(documento_original)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Descifra un expediente (RSA-OAEP + AES-256-CBC).")
    parser.add_argument("--documento-cifrado", default="documento_cifrado.bin")
    parser.add_argument("--clave-aes-envuelta", default="clave_aes_envuelta.bin")
    parser.add_argument("--clave-privada-rsa", default="rsa_privada.pem")
    parser.add_argument("--salida", default="documento_descifrado.txt")
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass("Ingresa la contraseña de RSA: ")

    try:
        descifrar(args.documento_cifrado, args.clave_aes_envuelta,
                  args.clave_privada_rsa, password, args.salida)
    except ValueError as e:
        # Contraseña incorrecta, PEM corrupto, o paquete alterado
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
    print("Documento descifrado correctamente con AES-256-CBC.")
    print(f"Archivo generado: {args.salida}")
