"""
conexion.py — Conexión del cliente local con el SERVIDOR CENTRAL.

Por esta conexión solo viajan:
    * login / registro (con tus 2 llaves PÚBLICAS),
    * listas de médicos y bandejas,
    * los 3 archivos .bin (documento_cifrado, clave_aes_envuelta, firma_documento).
NUNCA viajan el documento en claro, los .pem privados ni sus contraseñas.

Seguridad del canal (HTTPS con certificado autofirmado):
    El servidor central imprime al arrancar la huella SHA-256 de su certificado.
    La primera vez, este cliente te muestra la huella que recibió y te pide
    compararla ("confianza en el primer uso"). Si coincide, la guarda en
    cliente/servidores_confiables.json y a partir de ahí SOLO acepta ese
    certificado (huella fijada / "certificate pinning"). Si alguien se pone
    en medio con otro certificado, la conexión se rechaza.
"""
import hashlib
import json
import ssl
import warnings
from pathlib import Path
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import InsecureRequestWarning

ARCHIVO_CONFIANZA = Path(__file__).resolve().parent / "servidores_confiables.json"


class ErrorConexion(Exception):
    pass


def normalizar_huella(h):
    return h.replace(":", "").replace(" ", "").strip().lower()


def formatear_huella(hex_):
    hex_ = hex_.upper()
    return ":".join(hex_[i:i + 2] for i in range(0, len(hex_), 2))


def huella_de_servidor(host, puerto):
    """Descarga el certificado del servidor (sin confiar todavía) y calcula su SHA-256."""
    pem = ssl.get_server_certificate((host, puerto), timeout=10)
    der = ssl.PEM_cert_to_DER_cert(pem)
    return hashlib.sha256(der).hexdigest()


class _AdaptadorHuellaFijada(HTTPAdapter):
    """Solo acepta el certificado cuya huella SHA-256 coincide exactamente."""
    def __init__(self, huella_hex, **kw):
        self._huella = normalizar_huella(huella_hex)
        super().__init__(**kw)

    def init_poolmanager(self, connections, maxsize, block=False, **kw):
        kw["assert_fingerprint"] = self._huella
        super().init_poolmanager(connections, maxsize, block=block, **kw)

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        params, ctx = super().build_connection_pool_key_attributes(request, verify, cert)
        # La cadena de CA no aplica (es autofirmado); lo que se verifica es la huella exacta.
        ctx["cert_reqs"] = "CERT_NONE"
        ctx["assert_fingerprint"] = self._huella
        return params, ctx


def _leer_confianza():
    try:
        return json.loads(ARCHIVO_CONFIANZA.read_text())
    except (OSError, ValueError):
        return {}


def _guardar_confianza(datos):
    ARCHIVO_CONFIANZA.write_text(json.dumps(datos, indent=2))


def resolver_huella(url_servidor, huella_cli=None, preguntar=True):
    """Decide qué huella fijar para este servidor:
       1) la que se pasó con --huella-servidor, o
       2) la guardada en servidores_confiables.json, o
       3) confianza en el primer uso: se muestra y se pregunta."""
    u = urlparse(url_servidor)
    if u.scheme != "https":
        return None
    clave = f"{u.hostname}:{u.port or 443}"
    real = huella_de_servidor(u.hostname, u.port or 443)
    confianza = _leer_confianza()

    if huella_cli:
        if normalizar_huella(huella_cli) != real:
            raise ErrorConexion(
                "La huella del certificado del servidor NO coincide con la que escribiste.\n"
                f"  Esperada: {formatear_huella(normalizar_huella(huella_cli))}\n"
                f"  Recibida: {formatear_huella(real)}\n"
                "Posible ataque de intermediario (o el servidor regeneró su certificado).")
        confianza[clave] = real
        _guardar_confianza(confianza)
        return real

    if clave in confianza:
        if confianza[clave] != real:
            raise ErrorConexion(
                f"¡El certificado de {clave} CAMBIÓ desde la última vez!\n"
                f"  Guardada: {formatear_huella(confianza[clave])}\n"
                f"  Recibida: {formatear_huella(real)}\n"
                "Si el servidor cambió de red (nueva IP), es normal: compara la huella nueva con la\n"
                "que imprime el servidor y arranca con --huella-servidor <huella>.\n"
                "Si no, alguien podría estar interceptando la conexión.")
        return real

    if not preguntar:
        raise ErrorConexion("Servidor desconocido: arranca con --huella-servidor <huella>.")
    print()
    print(f"  Primera conexión con {clave}.")
    print("  Huella SHA-256 del certificado que recibí:")
    print(f"    {formatear_huella(real)}")
    print("  Compárala con la que imprimió el servidor central al arrancar.")
    if input("  ¿Coinciden? (s/n): ").strip().lower() not in ("s", "si", "sí", "y", "yes"):
        raise ErrorConexion("Conexión cancelada: la huella no fue confirmada.")
    confianza[clave] = real
    _guardar_confianza(confianza)
    return real


class ServidorCentral:
    """Sesión HTTP(S) con el servidor central. Una por cliente local (un médico)."""

    def __init__(self, url, huella_hex=None):
        self.url = url.rstrip("/")
        self.s = requests.Session()
        self._verify = True
        if huella_hex:
            self.s.mount("https://", _AdaptadorHuellaFijada(huella_hex))
            # La cadena de CA no aplica (autofirmado): la verificación la hace la huella fijada.
            # Se pasa en cada petición porque variables como REQUESTS_CA_BUNDLE pisan session.verify.
            self._verify = False
            warnings.filterwarnings("ignore", category=InsecureRequestWarning)

    def _pedir(self, metodo, ruta, **kw):
        try:
            return self.s.request(metodo, self.url + ruta, timeout=60, verify=self._verify, **kw)
        except requests.exceptions.SSLError as e:
            raise ErrorConexion(f"El certificado del servidor central no es el esperado: {e}")
        except requests.exceptions.RequestException as e:
            raise ErrorConexion(f"No hay conexión con el servidor central ({self.url}): {e}")

    def get(self, ruta, **kw):
        return self._pedir("GET", ruta, **kw)

    def post(self, ruta, **kw):
        return self._pedir("POST", ruta, **kw)

    def olvidar_sesion(self):
        self.s.cookies.clear()
