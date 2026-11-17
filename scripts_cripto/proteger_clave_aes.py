"""
proteger_clave_aes.py — PASO 3 DEL PIZARRON: COMPARTIR DOC ENTRE MEDICOS.

Envuelve la llave AES con RSA-OAEP (SHA-256, MGF1) usando la clave PÚBLICA
del DESTINATARIO. Así solo el destinatario podrá recuperar la K_AES con su
clave PRIVADA RSA.

Diferencia con el script original: éste NO genera las claves RSA aquí (el médico
ya las generó una sola vez con firma_cifrado.py). Solo hace el envolvimiento.

Uso:
    python3 proteger_clave_aes.py \\
        --clave-aes /tmp/clave_aes.key \\
        --clave-publica-rsa /tmp/bruno_publica_rsa.pem \\
        --salida /tmp/clave_aes_envuelta.bin
"""
import argparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def proteger(ruta_clave_aes, ruta_clave_publica_rsa, ruta_salida):
    # 1. Leer la llave AES (debe ser de 256 bits = 32 bytes)
    clave_aes = open(ruta_clave_aes, "rb").read()
    if len(clave_aes) != 32:
        raise SystemExit("Error: la llave AES debe tener 256 bits.")

    # 2. Cargar la clave PUBLICA RSA del destinatario
    with open(ruta_clave_publica_rsa, "rb") as archivo:
        clave_publica = serialization.load_pem_public_key(archivo.read())

    # 3. Proteger la llave AES mediante RSA-OAEP (SHA-256, MGF1)
    clave_aes_envuelta = clave_publica.encrypt(
        clave_aes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # 4. Guardar la llave AES envuelta
    with open(ruta_salida, "wb") as archivo:
        archivo.write(clave_aes_envuelta)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Envuelve la K_AES con RSA-OAEP usando la pública del destinatario.")
    parser.add_argument("--clave-aes", default="clave_aes.key")
    parser.add_argument("--clave-publica-rsa", default="rsa_publica.pem")
    parser.add_argument("--salida", default="clave_aes_envuelta.bin")
    args = parser.parse_args()
    proteger(args.clave_aes, args.clave_publica_rsa, args.salida)
    print("Llave AES protegida mediante RSA-OAEP.")
    print(f"Archivo generado: {args.salida}")
