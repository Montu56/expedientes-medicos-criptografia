"""
alterar_expediente.py — Herramienta de prueba para demostrar la detección de alteración.

Voltea 1 bit de un archivo del expediente para simular un atacante que modificó
el servidor. Al abrir ese expediente, el receptor verá la firma INVALIDA.

Uso:
    python3 alterar_expediente.py 1                          # voltea 1 bit del IV del documento_cifrado.bin
    python3 alterar_expediente.py 1 --archivo firma --byte 10
    python3 alterar_expediente.py 1 --archivo clave --byte 50
    python3 alterar_expediente.py 1 --restaurar
"""
import argparse
import os
from pathlib import Path

NOMBRES = {
    "documento": "documento_cifrado.bin",
    "firma":     "firma_documento.bin",
    "clave":     "clave_aes_envuelta.bin",
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("expediente_id", type=int)
    parser.add_argument("--archivo", choices=list(NOMBRES), default="documento")
    parser.add_argument("--byte", type=int, default=0, help="Byte a alterar (0-based o -1 = último).")
    parser.add_argument("--restaurar", action="store_true", help="Restaura el .bak hecho previamente.")
    args = parser.parse_args()

    base = Path(os.environ.get("SERVIDOR_DATOS") or Path(__file__).parent / "datos")
    carpeta = base / "almacenamiento" / f"expediente_{args.expediente_id:04d}"
    objetivo = carpeta / NOMBRES[args.archivo]
    respaldo = objetivo.with_suffix(objetivo.suffix + ".bak")

    if not objetivo.exists():
        raise SystemExit(f"No existe {objetivo}")

    if args.restaurar:
        if not respaldo.exists():
            raise SystemExit(f"No hay respaldo en {respaldo}")
        datos = respaldo.read_bytes()
        objetivo.write_bytes(datos)
        respaldo.unlink()
        print(f"[OK] Restaurado {objetivo.name} desde {respaldo.name}")
        return

    datos = bytearray(objetivo.read_bytes())
    i = args.byte if args.byte >= 0 else len(datos) + args.byte
    if not respaldo.exists():
        respaldo.write_bytes(bytes(datos))
    datos[i] ^= 0x01
    objetivo.write_bytes(bytes(datos))
    print(f"[OK] Alterado byte {i} de {objetivo.name} (XOR 0x01). Respaldo en {respaldo.name}.")
    print(f"     Abre el expediente en el frontend: la firma debe salir INVALIDA.")
    print(f"     Para restaurar: python3 alterar_expediente.py {args.expediente_id} "
          f"--archivo {args.archivo} --restaurar")


if __name__ == "__main__":
    main()
