"""
crypto_servicio.py — Puente entre el CLIENTE LOCAL y los scripts del profesor.

(Es el mismo archivo que antes vivía en servidor/; la lógica no cambió.
 Lo único que cambió es DÓNDE corre: ahora en la computadora del médico.)

El cliente NO reimplementa criptografía. Para cada operación invoca el script
correspondiente con subprocess, en una carpeta temporal única por petición.
Al terminar, borra TODOS los archivos sensibles (clave_privada temporal,
K_AES en claro, documento en claro).

Esto garantiza que:
    * Las claves privadas del médico solo pasan por SU PROPIA computadora,
      lo que tardan los scripts (típicamente <1 segundo), en una carpeta temporal.
    * Nunca viajan por la red ni llegan al servidor central.
    * Al servidor central solo viajan los 3 .bin que devuelve proteger_paquete().
"""
import os
import secrets
import shutil
import subprocess
import sys
import traza_criptografica  # TRAZA_MATEMATICA_LOCAL_V1
from pathlib import Path

RAIZ_SCRIPTS = Path(__file__).resolve().parent.parent / "scripts_cripto"

NOMBRE_DOC_CIFRADO   = "documento_cifrado.bin"
NOMBRE_CLAVE_ENVUELTA = "clave_aes_envuelta.bin"
NOMBRE_FIRMA         = "firma_documento.bin"


class ErrorContrasenaIncorrecta(Exception):
    pass


class ErrorFirmaInvalida(Exception):
    pass


class ErrorPaqueteCorrupto(Exception):
    pass


class _Caja:
    """Carpeta temporal donde pasan los archivos sensibles. Se borra siempre."""
    def __init__(self, raiz_tmp):
        nombre = secrets.token_hex(8)
        self.ruta = Path(raiz_tmp) / f"caja_{nombre}"
        self.ruta.mkdir(parents=True, exist_ok=False)

    def guardar(self, nombre, contenido):
        p = self.ruta / nombre
        p.write_bytes(contenido)
        return p

    def leer(self, nombre):
        return (self.ruta / nombre).read_bytes()

    def ruta_a(self, nombre):
        return self.ruta / nombre

    def destruir(self):
        """Sobrescribe el contenido con basura antes de borrar los archivos."""
        if not self.ruta.exists():
            return
        for p in self.ruta.rglob("*"):
            if p.is_file():
                try:
                    tamano = p.stat().st_size
                    with open(p, "r+b") as f:
                        f.write(os.urandom(tamano))
                        f.flush()
                        os.fsync(f.fileno())
                except OSError:
                    pass
        shutil.rmtree(self.ruta, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.destruir()


def _correr(script, argumentos, password=None):
    """Invoca un script del profesor. Si recibe password, se la manda por stdin."""
    cmd = [sys.executable, str(RAIZ_SCRIPTS / script)] + argumentos
    entrada = (password + "\n") if password is not None else None
    r = subprocess.run(cmd, input=entrada, capture_output=True, text=True, timeout=30)
    return r


# =============================================================================
# EMISOR (al enviar un expediente)
# =============================================================================
def proteger_paquete(documento_bytes, pem_privada_ecdsa_bytes, password_ecdsa,
                     pem_publica_rsa_receptor_bytes, raiz_tmp, modo_demo=False):
    """Pasa el documento por los 3 pasos del pizarrón y devuelve los 3 .bin.
       Borra todo rastro de la clave privada del emisor al terminar."""
    with _Caja(raiz_tmp) as caja:
        caja.guardar("documento.bin", documento_bytes)
        caja.guardar("alicia_privada_ecdsa.pem", pem_privada_ecdsa_bytes)
        caja.guardar("bruno_publica_rsa.pem", pem_publica_rsa_receptor_bytes)

        # PASO 1 DEL PIZARRON: firmar_documento.py
        r = _correr("firmar_documento.py", [
            "--documento",      str(caja.ruta_a("documento.bin")),
            "--clave-privada",  str(caja.ruta_a("alicia_privada_ecdsa.pem")),
            "--salida",         str(caja.ruta_a(NOMBRE_FIRMA)),
            "--password-stdin",
        ], password=password_ecdsa)
        if r.returncode != 0:
            raise ErrorContrasenaIncorrecta("Contraseña ECDSA incorrecta o PEM inválido.")

        # PASO 2 DEL PIZARRON: cifrar_documento.py
        r = _correr("cifrar_documento.py", [
            "--documento",      str(caja.ruta_a("documento.bin")),
            "--salida-cifrado", str(caja.ruta_a(NOMBRE_DOC_CIFRADO)),
            "--salida-clave",   str(caja.ruta_a("clave_aes.key")),
        ])
        if r.returncode != 0:
            raise RuntimeError(f"cifrar_documento.py falló: {r.stderr}")

        # PASO 3 DEL PIZARRON: proteger_clave_aes.py
        r = _correr("proteger_clave_aes.py", [
            "--clave-aes",          str(caja.ruta_a("clave_aes.key")),
            "--clave-publica-rsa",  str(caja.ruta_a("bruno_publica_rsa.pem")),
            "--salida",             str(caja.ruta_a(NOMBRE_CLAVE_ENVUELTA)),
        ])
        if r.returncode != 0:
            raise RuntimeError(f"proteger_clave_aes.py falló: {r.stderr}")

        paquete = {
            NOMBRE_DOC_CIFRADO:   caja.leer(NOMBRE_DOC_CIFRADO),
            NOMBRE_CLAVE_ENVUELTA: caja.leer(NOMBRE_CLAVE_ENVUELTA),
            NOMBRE_FIRMA:         caja.leer(NOMBRE_FIRMA),
        }
        if modo_demo:
            paquete["traza"] = traza_criptografica.traza_envio(
                documento_bytes, paquete[NOMBRE_FIRMA], paquete[NOMBRE_DOC_CIFRADO],
                caja.leer("clave_aes.key"), pem_privada_ecdsa_bytes,
                password_ecdsa, pem_publica_rsa_receptor_bytes)
        return paquete


# =============================================================================
# RECEPTOR (al abrir un expediente)
# =============================================================================
def abrir_paquete(documento_cifrado_bytes, clave_envuelta_bytes, firma_bytes,
                  pem_privada_rsa_bytes, password_rsa,
                  pem_publica_ecdsa_emisor_bytes, raiz_tmp, modo_demo=False):
    """
    PASO 4 DEL PIZARRON (RSA-OAEP → AES-CBC) y luego PASO 5 (verificar firma).
    Devuelve dict con:
        estado  : "valido" | "corrupto" | "firma_invalida"
        pasos   : lista con cada operación (visible para la UI)
        documento_bytes : bytes del documento si estado = valido
    Borra la clave privada del receptor y el documento en claro al terminar.
    """
    pasos = []
    resultado = {"estado": None, "pasos": pasos, "documento_bytes": None}

    with _Caja(raiz_tmp) as caja:
        caja.guardar(NOMBRE_DOC_CIFRADO,   documento_cifrado_bytes)
        caja.guardar(NOMBRE_CLAVE_ENVUELTA, clave_envuelta_bytes)
        caja.guardar(NOMBRE_FIRMA,         firma_bytes)
        caja.guardar("bruno_privada_rsa.pem", pem_privada_rsa_bytes)
        caja.guardar("alicia_publica_ecdsa.pem", pem_publica_ecdsa_emisor_bytes)

        # PASO 4 DEL PIZARRON: descifrar_documento.py (RSA-OAEP + AES-CBC)
        r = _correr("descifrar_documento.py", [
            "--documento-cifrado",     str(caja.ruta_a(NOMBRE_DOC_CIFRADO)),
            "--clave-aes-envuelta",    str(caja.ruta_a(NOMBRE_CLAVE_ENVUELTA)),
            "--clave-privada-rsa",     str(caja.ruta_a("bruno_privada_rsa.pem")),
            "--salida",                str(caja.ruta_a("documento_descifrado.bin")),
            "--password-stdin",
        ], password=password_rsa)
        if r.returncode != 0:
            err = (r.stderr or "").lower()
            if "bad decrypt" in err or "incorrect" in err or "could not deserialize" in err or "invalid password" in err:
                raise ErrorContrasenaIncorrecta("Contraseña RSA incorrecta o PEM inválido.")
            # cualquier otro ValueError → paquete alterado
            pasos.append({"paso": "RSA-OAEP + AES-CBC", "ok": False,
                          "detalle": "El paquete está corrupto o fue alterado."})
            resultado["estado"] = "corrupto"
            return resultado
        pasos.append({"paso": "RSA-OAEP", "ok": True,
                      "detalle": "Llave AES recuperada con tu clave privada RSA (en memoria del servidor)."})
        pasos.append({"paso": "AES-256-CBC", "ok": True,
                      "detalle": "Documento descifrado y padding PKCS7 retirado."})

        # PASO 5 DEL PIZARRON: verificar_firma.py
        r = _correr("verificar_firma.py", [
            "--documento",            str(caja.ruta_a("documento_descifrado.bin")),
            "--firma",                str(caja.ruta_a(NOMBRE_FIRMA)),
            "--clave-publica-ecdsa",  str(caja.ruta_a("alicia_publica_ecdsa.pem")),
        ])
        if r.returncode != 0:
            pasos.append({"paso": "ECDSA P-256", "ok": False,
                          "detalle": "Firma INVALIDA: el documento o la firma fueron modificados."})
            resultado["estado"] = "firma_invalida"
            return resultado   # contenido bloqueado

        pasos.append({"paso": "ECDSA P-256", "ok": True,
                      "detalle": "Firma valida: el documento no fue alterado."})
        resultado["estado"] = "valido"
        resultado["documento_bytes"] = caja.leer("documento_descifrado.bin")
        if modo_demo:
            resultado["traza"] = traza_criptografica.traza_recepcion(
                resultado["documento_bytes"], firma_bytes, documento_cifrado_bytes,
                pem_publica_ecdsa_emisor_bytes)
        return resultado
