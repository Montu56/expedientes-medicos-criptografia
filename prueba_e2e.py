"""
prueba_e2e.py — Prueba automática del sistema con CIFRADO DE EXTREMO A EXTREMO.

Arma el escenario real completo:
    * 1 SERVIDOR CENTRAL por HTTPS (certificado autofirmado).
    * 2 CLIENTES LOCALES (la "computadora de Alicia" y la "computadora de Bruno"),
      cada uno con la huella del certificado del central fijada.
    * Una "grabadora" en el central que guarda TODO lo que le llega por la red.

Pruebas (las mismas de antes, ahora a través de los clientes locales):
  1. Flujo feliz: Alicia envía, Bruno abre y verifica la firma.
  2-4. Alteraciones en el servidor (IV, firma, llave envuelta) se detectan.
  5. Contraseñas incorrectas → 403 (y se detectan sin tocar el servidor central).
  6. Control de acceso: solo el receptor descarga/abre.
  7. .pem privado que no corresponde → se rechaza.
  8. Lo que viajó al central: ni documento en claro, ni .pem privados, ni sus contraseñas.
  9. El central rechaza llaves privadas y paquetes mal formados.
 10. Huella fijada: un certificado distinto se rechaza (anti intermediario).
 11. El cliente local solo atiende a 127.0.0.1 de su propia computadora.
 12. Disco del central: sin llaves privadas ni documentos en claro.
"""
import io
import logging
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

import requests
from werkzeug.serving import make_server

logging.getLogger("werkzeug").setLevel(logging.ERROR)

RAIZ = Path(__file__).resolve().parent
sys.path.insert(0, str(RAIZ / "servidor"))
sys.path.insert(0, str(RAIZ / "cliente"))

import app as modulo_central            # noqa: E402
import tls                              # noqa: E402
import cliente_local                    # noqa: E402
from conexion import ErrorConexion, ServidorCentral, resolver_huella   # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="expmed_e2e_"))
DATOS = TMP / "datos_servidor_central"
LLAVES_ALICIA = TMP / "llaves_alicia"
LLAVES_BRUNO = TMP / "llaves_bruno"
P_CENTRAL, P_ALICIA, P_BRUNO = 5790, 5791, 5792
URL_CENTRAL = f"https://127.0.0.1:{P_CENTRAL}"
URL_ALICIA = f"http://127.0.0.1:{P_ALICIA}"
URL_BRUNO = f"http://127.0.0.1:{P_BRUNO}"

DOCUMENTO = b"EXPEDIENTE MEDICO\nPaciente: Juan Perez\nDiagnostico: Hipertension\n"
PW = {"alicia": ("firma-alicia", "rsa-alicia"), "bruno": ("firma-bruno", "rsa-bruno")}

LO_QUE_LLEGO_AL_CENTRAL = []      # cuerpos de TODAS las peticiones recibidas por el central


class Grabadora:
    """Middleware WSGI: copia cada cuerpo de petición que recibe el servidor central."""
    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        largo = int(environ.get("CONTENT_LENGTH") or 0)
        cuerpo = environ["wsgi.input"].read(largo) if largo else b""
        LO_QUE_LLEGO_AL_CENTRAL.append((environ["PATH_INFO"], cuerpo))
        environ["wsgi.input"] = io.BytesIO(cuerpo)
        return self.app(environ, start_response)


def arrancar(app, puerto, ssl_context=None):
    srv = make_server("127.0.0.1", puerto, app, threaded=True, ssl_context=ssl_context)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Sistema(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cert, llave, cls.huella_central = tls.asegurar_certificado(TMP / "tls")
        central_app = modulo_central.crear_app(DATOS, puerto=P_CENTRAL, https=True)
        central_app.wsgi_app = Grabadora(central_app.wsgi_app)
        cls.servidores = [arrancar(central_app, P_CENTRAL, (str(cert), str(llave)))]
        for puerto, nombre in ((P_ALICIA, "alicia"), (P_BRUNO, "bruno")):
            central = ServidorCentral(URL_CENTRAL, cls.huella_central)
            cls.servidores.append(arrancar(
                cliente_local.crear_cliente(central, puerto=puerto, raiz_tmp=TMP / f"tmp_pc_{nombre}"), puerto))

        cls._generar_llaves("alicia", LLAVES_ALICIA)
        cls._generar_llaves("bruno", LLAVES_BRUNO)
        cls._registrar(URL_ALICIA, "alicia", "alicia123", "Dra. Alicia Ramírez", "Cardiología", LLAVES_ALICIA)
        cls._registrar(URL_BRUNO, "bruno", "bruno123", "Dr. Bruno Hernández", "Medicina Interna", LLAVES_BRUNO)

    @classmethod
    def tearDownClass(cls):
        for s in cls.servidores:
            s.shutdown()

    @staticmethod
    def _generar_llaves(medico, carpeta):
        carpeta.mkdir(parents=True, exist_ok=True)
        r = subprocess.run(
            [sys.executable, str(RAIZ / "scripts_cripto" / "firma_cifrado.py"),
             "--medico", medico, "--carpeta", str(carpeta), "--passwords-stdin"],
            input="\n".join(PW[medico]) + "\n", capture_output=True, text=True)
        assert r.returncode == 0, r.stderr

    @staticmethod
    def _registrar(url, usuario, contrasena, nombre, especialidad, carpeta):
        with open(carpeta / f"{usuario}_publica_ecdsa.pem", "rb") as fe, \
             open(carpeta / f"{usuario}_publica_rsa.pem", "rb") as fr:
            r = requests.post(f"{url}/api/registro", data={
                "usuario": usuario, "contrasena": contrasena, "nombre": nombre, "especialidad": especialidad,
            }, files={"clave_publica_ecdsa": ("pub_ecdsa.pem", fe), "clave_publica_rsa": ("pub_rsa.pem", fr)})
        assert r.status_code == 200, r.text

    @staticmethod
    def _login(url, usuario, contrasena):
        r = requests.post(f"{url}/api/login", json={"usuario": usuario, "contrasena": contrasena})
        assert r.status_code == 200, r.text

    def _id_de(self, url, usuario):
        return next(m["id"] for m in requests.get(f"{url}/api/medicos").json()["medicos"] if m["usuario"] == usuario)

    # Alicia usa SU cliente local (su computadora)
    def _enviar(self, documento=DOCUMENTO, pw=PW["alicia"][0], pem=LLAVES_ALICIA / "alicia_privada_ecdsa.pem"):
        self._login(URL_ALICIA, "alicia", "alicia123")
        with open(pem, "rb") as f_pem:
            return requests.post(f"{URL_ALICIA}/api/enviar", data={
                "receptor_id": self._id_de(URL_ALICIA, "bruno"), "password_ecdsa": pw,
            }, files={
                "archivo": ("expediente.txt", io.BytesIO(documento), "text/plain"),
                "clave_privada_ecdsa": ("priv.pem", f_pem, "application/x-pem-file"),
            })

    # Bruno usa SU cliente local (su computadora)
    def _abrir(self, exp_id, pw=PW["bruno"][1], url=URL_BRUNO, usuario="bruno",
               pem=LLAVES_BRUNO / "bruno_privada_rsa.pem"):
        self._login(url, usuario, f"{usuario}123")
        with open(pem, "rb") as f_pem:
            return requests.post(f"{url}/api/expedientes/{exp_id}/abrir", data={"password_rsa": pw},
                                 files={"clave_privada_rsa": ("priv.pem", f_pem, "application/x-pem-file")})

    def _alterar(self, exp_id, *args):
        r = subprocess.run([sys.executable, str(RAIZ / "servidor" / "alterar_expediente.py"), str(exp_id), *args],
                           env={**os.environ, "SERVIDOR_DATOS": str(DATOS)}, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def _nuevo(self):
        r = self._enviar()
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["expediente_id"]

    # =========================================================================
    def test_01_flujo_feliz(self):
        exp_id = self._nuevo()
        r = self._abrir(exp_id).json()
        self.assertEqual(r["estado"], "valido", r)
        import base64
        self.assertEqual(base64.b64decode(r["documento_base64"]), DOCUMENTO)
        print(f"\n   [OK] Flujo E2E: Alicia cifró en su PC (#{exp_id}); Bruno descifró y verificó en su PC.")

    def test_02_alteracion_documento_iv(self):
        exp_id = self._nuevo()
        self._alterar(exp_id)
        r = self._abrir(exp_id).json()
        self.assertEqual(r["estado"], "firma_invalida")
        self.assertNotIn("documento_base64", r)
        self._alterar(exp_id, "--restaurar")
        self.assertEqual(self._abrir(exp_id).json()["estado"], "valido")
        print(f"   [OK] 1 bit del IV alterado en el central (#{exp_id}): firma inválida; al restaurar, válida.")

    def test_03_alteracion_firma(self):
        exp_id = self._nuevo()
        self._alterar(exp_id, "--archivo", "firma", "--byte", "5")
        self.assertEqual(self._abrir(exp_id).json()["estado"], "firma_invalida")
        print(f"   [OK] Firma alterada (#{exp_id}): firma inválida.")

    def test_04_alteracion_clave_envuelta(self):
        exp_id = self._nuevo()
        self._alterar(exp_id, "--archivo", "clave", "--byte", "40")
        self.assertEqual(self._abrir(exp_id).json()["estado"], "corrupto")
        print(f"   [OK] K_AES envuelta alterada (#{exp_id}): paquete corrupto.")

    def test_05_contrasenas_incorrectas(self):
        self.assertEqual(self._enviar(pw="mala").status_code, 403)
        exp_id = self._nuevo()
        self.assertEqual(self._abrir(exp_id, "mala").status_code, 403)
        print("   [OK] Contraseñas incorrectas rechazadas con 403 por el cliente local.")

    def test_06_control_de_acceso(self):
        exp_id = self._nuevo()
        # Alicia (emisora, no receptora) intenta abrirlo desde su computadora: el central no le da los .bin
        r = self._abrir(exp_id, PW["alicia"][1], url=URL_ALICIA, usuario="alicia",
                        pem=LLAVES_ALICIA / "alicia_privada_rsa.pem")
        self.assertEqual(r.status_code, 403)
        anonimo = ServidorCentral(URL_CENTRAL, self.huella_central)       # sin iniciar sesión
        self.assertEqual(anonimo.get("/api/recibidos").status_code, 401)
        self.assertEqual(anonimo.get(f"/api/expedientes/{exp_id}/bin/documento").status_code, 401)
        print("   [OK] Solo el receptor descarga los .bin; sin sesión no se accede a nada.")

    def test_07_clave_privada_no_corresponde(self):
        r = self._enviar(pw=PW["bruno"][0], pem=LLAVES_BRUNO / "bruno_privada_ecdsa.pem")
        self.assertEqual(r.status_code, 400)
        self.assertIn("NO corresponde", r.json()["error"])
        print("   [OK] Una .pem privada que no corresponde a la pública registrada se rechaza.")

    def test_08_lo_que_viajo_al_central(self):
        self._nuevo()
        self.assertTrue(any(ruta == "/api/enviar" for ruta, _ in LO_QUE_LLEGO_AL_CENTRAL))
        ejemplo = DOCUMENTO
        for ruta, cuerpo in LO_QUE_LLEGO_AL_CENTRAL:
            self.assertNotIn(b"PRIVATE KEY", cuerpo, f"¡Llegó una llave privada a {ruta}!")
            self.assertNotIn(b"Juan Perez", cuerpo, f"¡Llegó el documento en claro a {ruta}!")
            self.assertNotIn(ejemplo[:30], cuerpo, f"¡Llegó el documento en claro a {ruta}!")
            for pw_ecdsa, pw_rsa in PW.values():
                self.assertNotIn(pw_ecdsa.encode(), cuerpo, f"¡Llegó una contraseña de .pem a {ruta}!")
                self.assertNotIn(pw_rsa.encode(), cuerpo, f"¡Llegó una contraseña de .pem a {ruta}!")
        envios = [c for r, c in LO_QUE_LLEGO_AL_CENTRAL if r == "/api/enviar"]
        campos = sorted({c.split(b'"')[0].decode() for c in envios[-1].split(b'name="')[1:]})
        self.assertEqual(campos, ["clave_aes_envuelta.bin", "documento_cifrado.bin", "firma_documento.bin",
                                  "nombre_archivo", "receptor_id", "tipo_mime"])
        print(f"   [OK] Al central llegaron {len(LO_QUE_LLEGO_AL_CENTRAL)} peticiones: ninguna con documento en "
              f"claro, .pem privado ni contraseña de .pem. Envío = {campos}")

    def test_09_central_rechaza_llaves_privadas(self):
        central = ServidorCentral(URL_CENTRAL, self.huella_central)
        central.post("/api/login", json={"usuario": "alicia", "contrasena": "alicia123"})
        r = central.post("/api/enviar", data={"receptor_id": 2, "nombre_archivo": "x", "tipo_mime": "text/plain"},
                         files={"clave_privada_ecdsa": ("p.pem", (LLAVES_ALICIA / "alicia_privada_ecdsa.pem").read_bytes()),
                                "documento_cifrado.bin": ("d", DOCUMENTO)})
        self.assertEqual(r.status_code, 400)
        r = central.post("/api/enviar", data={"receptor_id": 2, "nombre_archivo": "x", "tipo_mime": "text/plain"},
                         files={"documento_cifrado.bin": ("d", DOCUMENTO), "clave_aes_envuelta.bin": ("c", b"x" * 384),
                                "firma_documento.bin": ("f", b"0" * 70)})
        self.assertEqual(r.status_code, 400)
        print("   [OK] El central rechaza llaves privadas y documentos sin cifrar.")

    def test_10_huella_fijada(self):
        with self.assertRaises(ErrorConexion):
            ServidorCentral(URL_CENTRAL, "00" * 32).get("/api/medicos")
        with self.assertRaises(ErrorConexion):
            resolver_huella(URL_CENTRAL, "AB:" * 31 + "AB")
        print("   [OK] Con una huella distinta, el cliente se niega a hablar con el central (anti intermediario).")

    def test_11_cliente_solo_local(self):
        r = requests.get(f"{URL_ALICIA}/api/sesion", headers={"Host": f"192.168.1.20:{P_ALICIA}"})
        self.assertEqual(r.status_code, 403)
        r = requests.post(f"{URL_ALICIA}/api/logout", headers={"Origin": "https://pagina-maliciosa.com"})
        self.assertEqual(r.status_code, 403)
        print("   [OK] El cliente local solo atiende a esta computadora (ni otras PCs ni otras páginas web).")

    def test_12_disco_del_central(self):
        for arch in DATOS.rglob("*"):
            if arch.is_file():
                contenido = arch.read_bytes()
                self.assertNotIn(b"PRIVATE KEY", contenido, f"Llave privada en el servidor: {arch}")
                self.assertNotIn(b"Juan Perez", contenido, f"Documento en claro en el servidor: {arch}")
        print("   [OK] En el disco del central no hay llaves privadas ni documentos en claro.")


if __name__ == "__main__":
    print(f"\n Carpetas temporales de la prueba: {TMP}")
    print(f" Central: {URL_CENTRAL}   Alicia: {URL_ALICIA}   Bruno: {URL_BRUNO}")
    unittest.main(verbosity=1)
