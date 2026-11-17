"""
firma_cifrado.py — Generador de llaves para UN médico.

Igual que el script original (ECDSA P-256 + RSA-3072, PKCS#8 con contraseña),
pero empaquetado para generar los CUATRO archivos de un médico en una sola corrida
y poner el nombre del médico como prefijo, para que dos médicos no se pisen los archivos.

Uso:
    python3 firma_cifrado.py --medico alicia
    python3 firma_cifrado.py --medico alicia --carpeta ~/mis_llaves

Genera (en la carpeta indicada):
    <medico>_privada_ecdsa.pem    (ECDSA P-256, cifrada con contraseña)
    <medico>_publica_ecdsa.pem    (ECDSA pública, para firmar/verificar)
    <medico>_privada_rsa.pem      (RSA-3072, cifrada con contraseña)
    <medico>_publica_rsa.pem      (RSA pública, para envolver la K_AES)
"""
import argparse
import sys
from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def pedir_contrasena(mensaje):
    while True:
        primera = getpass(mensaje)
        if not primera:
            print("  La contraseña no puede estar vacía.")
            continue
        if getpass("  Repítela: ") != primera:
            print("  No coinciden, intenta de nuevo.")
            continue
        return primera


def leer_contrasena_stdin(mensaje):
    """Lee UNA contraseña por línea de stdin (para pruebas automáticas y scripts)."""
    linea = sys.stdin.readline()
    if not linea:
        raise SystemExit(f"ERROR: no se recibió contraseña por stdin para '{mensaje}'.")
    return linea.rstrip("\n")


def generar_para_medico(medico, carpeta, interactivo=True):
    carpeta.mkdir(parents=True, exist_ok=True)
    archivos = {
        "privada_ecdsa": carpeta / f"{medico}_privada_ecdsa.pem",
        "publica_ecdsa": carpeta / f"{medico}_publica_ecdsa.pem",
        "privada_rsa":   carpeta / f"{medico}_privada_rsa.pem",
        "publica_rsa":   carpeta / f"{medico}_publica_rsa.pem",
    }
    existentes = [str(r) for r in archivos.values() if r.exists()]
    if existentes:
        raise SystemExit(f"ERROR: ya existen archivos de {medico}: {existentes}. No se sobrescribieron.")

    print(f"Generando llaves para {medico} en {carpeta}")
    print()
    if interactivo:
        pw_ecdsa = pedir_contrasena("Contraseña para la clave privada ECDSA (firmar): ")
        pw_rsa   = pedir_contrasena("Contraseña para la clave privada RSA (descifrar): ")
    else:
        pw_ecdsa = leer_contrasena_stdin("ECDSA")
        pw_rsa   = leer_contrasena_stdin("RSA")

    # ---------- ECDSA P-256 (idéntico al script original) ----------
    clave_privada_ecdsa = ec.generate_private_key(ec.SECP256R1())
    clave_publica_ecdsa = clave_privada_ecdsa.public_key()

    archivos["privada_ecdsa"].write_bytes(
        clave_privada_ecdsa.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(pw_ecdsa.encode("utf-8")),
        )
    )
    archivos["publica_ecdsa"].write_bytes(
        clave_publica_ecdsa.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    # ---------- RSA-3072 (idéntico al script original) ----------
    clave_privada_rsa = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    clave_publica_rsa = clave_privada_rsa.public_key()

    archivos["privada_rsa"].write_bytes(
        clave_privada_rsa.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(pw_rsa.encode("utf-8")),
        )
    )
    archivos["publica_rsa"].write_bytes(
        clave_publica_rsa.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    print()
    print("CLAVES GENERADAS:")
    for k, r in archivos.items():
        marca = "PRIVADA (NO COMPARTIR)" if "privada" in k else "PUBLICA (subir al servidor)"
        print(f"  [{marca:>28}] {r}")
    print()
    print("Siguiente paso:")
    print(f"  1. Abre el frontend del servidor en el navegador.")
    print(f"  2. 'Registrarme como nuevo médico' → sube los dos archivos PÚBLICOS:")
    print(f"       - {archivos['publica_ecdsa'].name}")
    print(f"       - {archivos['publica_rsa'].name}")
    print(f"  3. Guarda los dos archivos PRIVADOS en un lugar seguro (USB, carpeta personal).")
    print(f"     Cada vez que envíes o abras un expediente, el navegador te pedirá uno de ellos.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Genera las 4 llaves (ECDSA + RSA) de un médico.")
    parser.add_argument("--medico", required=True, help="Nombre corto del médico, ej. 'alicia' o 'bruno'.")
    parser.add_argument("--carpeta", default=".", help="Carpeta donde guardar los .pem (default: carpeta actual).")
    parser.add_argument("--passwords-stdin", action="store_true",
                        help="Lee las dos contraseñas por stdin (ECDSA en la 1ra línea, RSA en la 2da). "
                             "Para pruebas automáticas. No pide confirmación.")
    args = parser.parse_args()
    generar_para_medico(args.medico.strip().lower(),
                        Path(args.carpeta).expanduser().resolve(),
                        interactivo=not args.passwords_stdin)
