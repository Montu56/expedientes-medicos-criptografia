"""
demo_rsa_oaep.py — Ejemplo paso a paso de RSA-3072 OAEP.

Uso:
    python3 demo_rsa_oaep.py

Requiere llaves de dos médicos generadas con firma_cifrado.py
en ~/mis_llaves_alicia y ~/mis_llaves_bruno.
"""
import os
import sys
from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

# Carpetas de llaves y salida
CARPETA        = Path.home() / "demo_rsa_oaep_salida"
LLAVES_ALICIA  = Path.home() / "mis_llaves_alicia"
LLAVES_BRUNO   = Path.home() / "mis_llaves_bruno"
CARPETA.mkdir(exist_ok=True)

# Configuración de RSA-OAEP: usa SHA-256 como hash y MGF1 como función de máscara.
# Es el mismo padding que usa proteger_clave_aes.py del proyecto.
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def hexdump(datos, lineas=2):
    """Muestra los primeros bytes en hexadecimal."""
    salida = []
    for i in range(0, min(len(datos), lineas * 16), 16):
        salida.append("    " + " ".join(f"{b:02x}" for b in datos[i:i+16]))
    if len(datos) > lineas * 16:
        salida.append(f"    ... ({len(datos) - lineas * 16} bytes más)")
    return "\n".join(salida)


# ===========================================================================
# OPCIONES DEL MENÚ
# ===========================================================================

def op_ver_llaves():
    """Lee y muestra los .pem de Alicia y Bruno."""
    print("\n1. LLAVES RSA DE LOS MEDICOS\n")
    for nombre, carpeta in [("ALICIA", LLAVES_ALICIA), ("BRUNO", LLAVES_BRUNO)]:
        print(f"--- {nombre} ---")
        # La PUBLICA es texto plano, cualquiera puede verla.
        pub = (carpeta / f"{nombre.lower()}_publica_rsa.pem").read_text()
        # La PRIVADA está CIFRADA con la contraseña del médico (PKCS#8).
        priv = (carpeta / f"{nombre.lower()}_privada_rsa.pem").read_text()
        print(f"PUBLICA ({len(pub)} bytes):")
        print("\n".join("  " + l for l in pub.strip().split("\n")[:3]), "\n  ...")
        print(f"PRIVADA ({len(priv)} bytes):")
        print("\n".join("  " + l for l in priv.strip().split("\n")[:3]), "\n  ...")
        print()


def op_generar_kaes():
    """Genera una K_AES aleatoria de 256 bits (32 bytes)."""
    print("\n2. GENERAR LA LLAVE AES (K_AES)\n")

    # os.urandom usa el generador aleatorio seguro del sistema (nunca random.random()).
    # 32 bytes = 256 bits = tamaño estándar de AES-256.
    k_aes = os.urandom(32)

    ruta = CARPETA / "clave_aes.key"
    ruta.write_bytes(k_aes)

    print(f"K_AES generada ({len(k_aes)} bytes), guardada en {ruta}")
    print("Contenido hexadecimal:")
    print(hexdump(k_aes))


def op_cifrar_kaes():
    """CIFRADO: Alicia protege la K_AES con la pública RSA de Bruno."""
    print("\n3. CIFRAR LA K_AES CON RSA-OAEP (ALICIA -> BRUNO)\n")

    # PASO 1: leer la K_AES que ya se generó
    ruta_kaes = CARPETA / "clave_aes.key"
    if not ruta_kaes.exists():
        print("ERROR: primero genera la K_AES (opción 2).")
        return
    k_aes = ruta_kaes.read_bytes()

    # PASO 2: cargar la llave PUBLICA RSA de Bruno (el destinatario).
    # Es pública, así que no necesita contraseña.
    pub = serialization.load_pem_public_key(
        (LLAVES_BRUNO / "bruno_publica_rsa.pem").read_bytes()
    )
    print(f"Llave pública RSA de Bruno cargada ({pub.key_size} bits).")

    # PASO 3: cifrar con RSA-OAEP.
    # Esta sola línea hace toda la criptografía:
    #   - Agrega padding OAEP con aleatoriedad
    #   - Eleva el bloque al exponente público (operación RSA)
    cifrada = pub.encrypt(k_aes, OAEP)

    # PASO 4: guardar el resultado (siempre 384 bytes para RSA-3072)
    ruta_cifrada = CARPETA / "clave_aes_cifrada.bin"
    ruta_cifrada.write_bytes(cifrada)

    print(f"Entrada:  {len(k_aes)} bytes")
    print(f"Salida:   {len(cifrada)} bytes (siempre 384 para RSA-3072)")
    print(f"Guardado en: {ruta_cifrada}")
    print("Primeros 32 bytes del resultado:")
    print(hexdump(cifrada))


def op_descifrar_kaes():
    """DESCIFRADO: Bruno recupera la K_AES con su llave privada RSA."""
    print("\n4. DESCIFRAR LA K_AES (BRUNO)\n")

    # PASO 1: leer la K_AES cifrada
    ruta_cifrada = CARPETA / "clave_aes_cifrada.bin"
    if not ruta_cifrada.exists():
        print("ERROR: primero cifra la K_AES (opción 3).")
        return
    cifrada = ruta_cifrada.read_bytes()

    # PASO 2: pedir la contraseña de la llave privada (oculta al teclear)
    pw = getpass("Contraseña RSA de Bruno: ")

    # PASO 3: cargar la llave PRIVADA de Bruno descifrada con esa contraseña.
    # El archivo .pem está cifrado con AES usando la contraseña (PKCS#8).
    try:
        priv = serialization.load_pem_private_key(
            (LLAVES_BRUNO / "bruno_privada_rsa.pem").read_bytes(),
            password=pw.encode(),
        )
    except ValueError:
        print("ERROR: contraseña incorrecta.")
        return

    # PASO 4: descifrar con RSA-OAEP (operación inversa).
    # Esta sola línea:
    #   - Eleva el bloque al exponente privado
    #   - Quita el padding OAEP y valida que sea correcto
    k_aes = priv.decrypt(cifrada, OAEP)

    # PASO 5: guardar la K_AES recuperada
    ruta_rec = CARPETA / "clave_aes_recuperada.key"
    ruta_rec.write_bytes(k_aes)

    print(f"Entrada:  {len(cifrada)} bytes")
    print(f"Salida:   {len(k_aes)} bytes (K_AES original)")
    print(f"Guardado en: {ruta_rec}")
    print("K_AES recuperada:")
    print(hexdump(k_aes))


def op_comparar():
    """Comprueba que la K_AES recuperada sea igual a la original."""
    print("\n5. COMPARAR K_AES ORIGINAL CON LA RECUPERADA\n")

    o = CARPETA / "clave_aes.key"
    r = CARPETA / "clave_aes_recuperada.key"
    if not o.exists() or not r.exists():
        print("ERROR: faltan archivos. Haz 2, 3 y 4 antes.")
        return

    k_o = o.read_bytes()
    k_r = r.read_bytes()

    print("ORIGINAL:")
    print(hexdump(k_o))
    print("RECUPERADA:")
    print(hexdump(k_r))

    # Comparación byte-por-byte
    if k_o == k_r:
        print("\nSon IDENTICAS: RSA-OAEP funcionó correctamente.")
    else:
        print("\nNO coinciden.")


def op_aleatoriedad():
    """Demuestra que OAEP añade aleatoriedad: dos cifrados de la misma K_AES
       salen diferentes."""
    print("\n6. PRUEBA: OAEP ES ALEATORIO CADA VEZ\n")

    ruta_kaes = CARPETA / "clave_aes.key"
    if not ruta_kaes.exists():
        print("ERROR: primero genera la K_AES (opción 2).")
        return
    k_aes = ruta_kaes.read_bytes()
    pub = serialization.load_pem_public_key(
        (LLAVES_BRUNO / "bruno_publica_rsa.pem").read_bytes()
    )

    # Ciframos la MISMA K_AES dos veces con la MISMA pública.
    # Con RSA puro darían igual; con OAEP salen distintas por la semilla aleatoria interna.
    c1 = pub.encrypt(k_aes, OAEP)
    c2 = pub.encrypt(k_aes, OAEP)

    print("Primer cifrado:")
    print(hexdump(c1))
    print("Segundo cifrado:")
    print(hexdump(c2))

    diferentes = sum(1 for a, b in zip(c1, c2) if a != b)
    print(f"\nBytes distintos: {diferentes} de {len(c1)} ({diferentes * 100 / len(c1):.1f}%)")
    if c1 != c2:
        print("Son DIFERENTES: OAEP añade aleatoriedad en cada cifrado.")


def op_limpiar():
    """Borra los archivos temporales de la demo."""
    print("\n0. LIMPIAR ARCHIVOS\n")
    archivos = list(CARPETA.glob("*"))
    if not archivos:
        print("No hay nada que borrar.")
        return
    for a in archivos:
        a.unlink()
    print(f"Borrados {len(archivos)} archivos de {CARPETA}.")


# ===========================================================================
# MENÚ
# ===========================================================================

OPCIONES = [
    ("1", "Ver las llaves RSA de los médicos",         op_ver_llaves),
    ("2", "Generar una K_AES aleatoria",               op_generar_kaes),
    ("3", "Cifrar la K_AES con RSA-OAEP (Alicia)",     op_cifrar_kaes),
    ("4", "Descifrar la K_AES (Bruno)",                op_descifrar_kaes),
    ("5", "Comparar K_AES original con la recuperada", op_comparar),
    ("6", "Prueba: OAEP es aleatorio cada vez",        op_aleatoriedad),
    ("0", "Limpiar archivos",                          op_limpiar),
]


def main():
    # Verificar que existan las llaves antes de empezar
    for carpeta, medico in [(LLAVES_ALICIA, "alicia"), (LLAVES_BRUNO, "bruno")]:
        for nombre in [f"{medico}_publica_rsa.pem", f"{medico}_privada_rsa.pem"]:
            if not (carpeta / nombre).exists():
                print(f"ERROR: falta {carpeta / nombre}")
                print("Genera las llaves con:")
                print("  python3 scripts_cripto/firma_cifrado.py --medico alicia --carpeta ~/mis_llaves_alicia")
                print("  python3 scripts_cripto/firma_cifrado.py --medico bruno  --carpeta ~/mis_llaves_bruno")
                sys.exit(1)

    while True:
        print("\nRSA-3072 OAEP")
        print(f"Salida: {CARPETA}\n")
        for num, texto, _ in OPCIONES:
            print(f"  {num}  {texto}")
        print("  q  Salir")

        op = input("\n> ").strip().lower()
        if op == "q":
            break
        for num, _, fn in OPCIONES:
            if op == num:
                fn()
                break
        else:
            print("Opción no válida.")


if __name__ == "__main__":
    main()
