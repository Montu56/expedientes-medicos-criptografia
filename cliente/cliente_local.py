"""
cliente_local.py — Programa local del médico (corre en SU computadora).

CIFRADO DE EXTREMO A EXTREMO con la MISMA lógica de siempre:
    * Los 6 scripts de scripts_cripto/ y crypto_servicio.py NO cambiaron.
    * Lo único que cambió es DÓNDE se ejecutan: aquí, en la computadora del
      médico, y no en el servidor central.

              TU COMPUTADORA                               SERVIDOR CENTRAL
   ┌─────────────────────────────────────────┐
   │ navegador ──► cliente_local.py          │
   │  (127.0.0.1)   │ crypto_servicio.py     │   solo 3 .bin
   │                │  └─ 6 scripts          │ ─────────────────►  guarda .bin
   │                │     (pasos 1-5)        │ ◄─────────────────  entrega .bin
   └─────────────────────────────────────────┘

Este programa:
    * Sirve las mismas páginas web de siempre, pero SOLO en 127.0.0.1
      (nadie más en el Wi-Fi puede entrar).
    * ENVIAR: recibe del navegador el documento + tu .pem privado ECDSA +
      contraseña (sin salir de tu PC), corre los pasos 1-3 con
      crypto_servicio.proteger_paquete() y sube al central los 3 .bin
      (más destinatario, nombre y tipo de archivo, que no van cifrados).
    * ABRIR: descarga los 3 .bin del central, corre los pasos 4-5 con
      crypto_servicio.abrir_paquete() usando tu .pem privado RSA, y le
      muestra el resultado a tu navegador.
    * Todo lo demás (login, registro, bandejas, perfil) lo reenvía tal cual
      al servidor central.

Uso:
    python3 cliente/cliente_local.py --servidor https://192.168.1.50:5050
    python3 cliente/cliente_local.py --servidor https://127.0.0.1:5050 --puerto 8002
Luego abre en tu navegador:  http://127.0.0.1:8001
"""
import argparse
import base64
import hashlib
import mimetypes
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from flask import Flask, jsonify, redirect, request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import crypto_servicio                                    # noqa: E402  (lógica original, sin cambios)
from conexion import ErrorConexion, ServidorCentral, resolver_huella   # noqa: E402

RAIZ_SCRIPTS = Path(__file__).resolve().parent.parent / "scripts_cripto"
TAMANO_MAX = 10 * 1024 * 1024


def crear_cliente(central, puerto=8001, raiz_tmp=None):
    """central: ServidorCentral ya configurado (URL + huella fijada)."""
    raiz_tmp = Path(raiz_tmp or Path(tempfile.gettempdir()) / f"expmed_cliente_{puerto}")
    raiz_tmp.mkdir(parents=True, exist_ok=True)

    app = Flask(__name__, static_folder="static", static_url_path="")
    app.config["MAX_CONTENT_LENGTH"] = TAMANO_MAX + 2 * 1024 * 1024

    hosts_validos = {f"127.0.0.1:{puerto}", f"localhost:{puerto}"}

    def error(mensaje, codigo):
        return jsonify({"ok": False, "error": mensaje}), codigo

    # ------------------------------------------------------------------------
    # Este programa maneja tus llaves privadas: solo acepta peticiones de
    # TU navegador en TU computadora (bloquea otras páginas web y DNS rebinding).
    # ------------------------------------------------------------------------
    @app.before_request
    def solo_esta_computadora():
        if request.host not in hosts_validos:
            return error("Esta aplicación solo se puede usar desde esta computadora.", 403)
        origen = request.headers.get("Origin")
        if request.method == "POST" and origen and origen.split("://", 1)[-1] not in hosts_validos:
            return error("Petición rechazada: no viene de esta aplicación.", 403)

    @app.after_request
    def sin_cache(resp):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.errorhandler(ErrorConexion)
    def sin_central(e):
        return error(str(e), 502)

    def reenviar(r):
        """Devuelve al navegador la respuesta del central tal cual."""
        try:
            datos = r.json()
        except ValueError:
            datos = {"ok": False, "error": f"Respuesta inesperada del servidor central ({r.status_code})."}
        return jsonify(datos), r.status_code

    def json_central(r):
        if r.status_code == 401:
            raise _NoAutenticado()
        datos = r.json()
        if not r.ok or datos.get("ok") is False:
            raise _ErrorCentral(datos.get("error") or f"Error {r.status_code}", r.status_code)
        return datos

    class _NoAutenticado(Exception):
        pass

    class _ErrorCentral(Exception):
        def __init__(self, msg, codigo):
            super().__init__(msg)
            self.codigo = codigo

    @app.errorhandler(_NoAutenticado)
    def no_autenticado(_):
        return error("Debes iniciar sesión.", 401)

    @app.errorhandler(_ErrorCentral)
    def error_central(e):
        return error(str(e), e.codigo)

    # ========================================================================
    # Páginas
    # ========================================================================
    @app.get("/")
    def inicio():
        return redirect("/bandeja.html")

    # ========================================================================
    # Reenvío al central (sin criptografía): login, registro, bandejas, perfil
    # ========================================================================
    @app.post("/api/login")
    def api_login():
        central.olvidar_sesion()
        return reenviar(central.post("/api/login", json=request.get_json(silent=True) or {}))

    @app.post("/api/logout")
    def api_logout():
        r = central.post("/api/logout")
        central.olvidar_sesion()
        return reenviar(r)

    @app.post("/api/registro")
    def api_registro():
        # Solo llaves PÚBLICAS. Si alguien elige por error un .pem privado, se frena AQUÍ,
        # antes de que salga de la computadora.
        archivos = {}
        for campo in ("clave_publica_ecdsa", "clave_publica_rsa"):
            f = request.files.get(campo)
            if f:
                contenido = f.read()
                if b"PRIVATE KEY" in contenido:
                    return error("Ese archivo es una llave privada. Aquí solo van tus llaves públicas (terminan en _publica_ecdsa.pem y _publica_rsa.pem).", 400)
                archivos[campo] = (f.filename or f"{campo}.pem", contenido, "application/x-pem-file")
        return reenviar(central.post("/api/registro", data=request.form.to_dict(), files=archivos))

    @app.get("/api/sesion")
    def api_sesion():
        return reenviar(central.get("/api/sesion"))

    @app.get("/api/medicos")
    def api_medicos():
        return reenviar(central.get("/api/medicos"))

    @app.get("/api/recibidos")
    def api_recibidos():
        return reenviar(central.get("/api/recibidos"))

    @app.get("/api/enviados")
    def api_enviados():
        return reenviar(central.get("/api/enviados"))

    @app.get("/api/expedientes/<int:exp_id>/metadata")
    def api_metadata(exp_id):
        return reenviar(central.get(f"/api/expedientes/{exp_id}/metadata"))

    # ========================================================================
    # EMISOR — pasos 1, 2 y 3 en ESTA computadora
    # ========================================================================
    @app.post("/api/enviar")
    def api_enviar():
        archivo = request.files.get("archivo")
        receptor_id = request.form.get("receptor_id", type=int)
        pem_privada_ecdsa = request.files.get("clave_privada_ecdsa")
        password_ecdsa = request.form.get("password_ecdsa") or ""
        modo_demo = request.form.get("modo_demo") == "1"  # TRAZA_MATEMATICA_LOCAL_V1

        if not archivo or not archivo.filename:
            return error("Selecciona el expediente que quieres enviar.", 400)
        if not receptor_id:
            return error("Elige a quién enviarlo.", 400)
        if not pem_privada_ecdsa or not pem_privada_ecdsa.filename:
            return error("Selecciona tu llave privada de firma (termina en _privada_ecdsa.pem).", 400)
        if not password_ecdsa:
            return error("Escribe la contraseña de tu llave de firma.", 400)

        documento = archivo.read()
        if not documento:
            return error("El archivo está vacío.", 400)
        if len(documento) > TAMANO_MAX:
            return error("El archivo supera los 10 MB.", 413)

        # Del central solo se piden datos PÚBLICOS: tu pública ECDSA y la pública RSA del receptor.
        sesion = json_central(central.get("/api/sesion"))
        if sesion["medico"]["id"] == receptor_id:
            return error("No puedes enviarte un expediente a ti mismo.", 400)
        receptor = json_central(central.get(f"/api/medicos/{receptor_id}/clave-rsa"))

        # PASOS 1, 2 y 3 DEL PIZARRÓN — exactamente la misma función de antes.
        try:
            paquete = crypto_servicio.proteger_paquete(
                documento_bytes=documento,
                pem_privada_ecdsa_bytes=pem_privada_ecdsa.read(),
                password_ecdsa=password_ecdsa,
                pem_publica_rsa_receptor_bytes=receptor["clave_publica_rsa"].encode("utf-8"),
                raiz_tmp=raiz_tmp,
                modo_demo=modo_demo,
            )
        except crypto_servicio.ErrorContrasenaIncorrecta:
            return error("La contraseña de tu llave de firma es incorrecta.", 403)
        except Exception as e:
            return error(f"Error al proteger el expediente: {e}", 500)

        # VERIFICACIÓN DE CONSISTENCIA (la misma que hacía el servidor, ahora local):
        # la firma recién hecha debe verificar con TU pública registrada.
        tmp_check = Path(tempfile.mkdtemp(prefix="chk_", dir=raiz_tmp))
        try:
            (tmp_check / "doc.bin").write_bytes(documento)
            (tmp_check / "firma.bin").write_bytes(paquete[crypto_servicio.NOMBRE_FIRMA])
            (tmp_check / "pub.pem").write_bytes(sesion["clave_publica_ecdsa"].encode("utf-8"))
            r = subprocess.run([sys.executable, str(RAIZ_SCRIPTS / "verificar_firma.py"),
                                "--documento", str(tmp_check / "doc.bin"),
                                "--firma", str(tmp_check / "firma.bin"),
                                "--clave-publica-ecdsa", str(tmp_check / "pub.pem")],
                               capture_output=True, text=True)
            if r.returncode != 0:
                return error("Esa llave privada de firma NO corresponde a tu cuenta. "
                             "Revisa que sea tu archivo _privada_ecdsa.pem.", 400)
        finally:
            shutil.rmtree(tmp_check, ignore_errors=True)

        # Lo ÚNICO que sale de esta computadora: los 3 .bin + a quién va + nombre/tipo de archivo.
        tipo_mime = archivo.mimetype or mimetypes.guess_type(archivo.filename)[0] or "application/octet-stream"
        r = central.post("/api/enviar", data={
            "receptor_id": receptor_id,
            "nombre_archivo": archivo.filename,
            "tipo_mime": tipo_mime,
        }, files={
            nombre: (nombre, paquete[nombre], "application/octet-stream")
            for nombre in (crypto_servicio.NOMBRE_DOC_CIFRADO,
                           crypto_servicio.NOMBRE_CLAVE_ENVUELTA,
                           crypto_servicio.NOMBRE_FIRMA)
        })
        datos = json_central(r)
        datos["mensaje"] = (f"Expediente firmado, cifrado y enviado a {receptor['medico']['nombre']}.")
        datos["detalle"]["huella_rsa_receptor"] = receptor["huella_rsa"]
        if modo_demo:
            # Solo a ESTE navegador local; la traza no viaja al central.
            datos["traza"] = paquete["traza"]
        return jsonify(datos), 201

    # ========================================================================
    # RECEPTOR — descargar los 3 .bin y pasos 4 y 5 en ESTA computadora
    # ========================================================================
    @app.post("/api/expedientes/<int:exp_id>/abrir")
    def api_abrir(exp_id):
        pem_privada_rsa = request.files.get("clave_privada_rsa")
        password_rsa = request.form.get("password_rsa") or ""
        modo_demo = request.form.get("modo_demo") == "1"
        if not pem_privada_rsa or not pem_privada_rsa.filename:
            return error("Selecciona tu llave privada de cifrado (termina en _privada_rsa.pem).", 400)
        if not password_rsa:
            return error("Escribe la contraseña de tu llave de cifrado.", 400)

        e = json_central(central.get(f"/api/expedientes/{exp_id}/metadata"))["expediente"]

        def bajar(cual):
            r = central.get(f"/api/expedientes/{exp_id}/bin/{cual}")
            if r.status_code != 200:
                json_central(r)            # convierte el error del central en respuesta
            return r.content

        doc_cifrado = bajar("documento")
        clave_env = bajar("clave")
        firma = bajar("firma")

        # PASOS 4 y 5 DEL PIZARRÓN — exactamente la misma función de antes.
        try:
            resultado = crypto_servicio.abrir_paquete(
                documento_cifrado_bytes=doc_cifrado,
                clave_envuelta_bytes=clave_env,
                firma_bytes=firma,
                pem_privada_rsa_bytes=pem_privada_rsa.read(),
                password_rsa=password_rsa,
                pem_publica_ecdsa_emisor_bytes=e["clave_publica_ecdsa_emisor"].encode("utf-8"),
                raiz_tmp=raiz_tmp,
                modo_demo=modo_demo,
            )
        except crypto_servicio.ErrorContrasenaIncorrecta:
            return error("La contraseña de tu llave de cifrado es incorrecta.", 403)
        except Exception as e_:
            return error(f"Error al abrir el expediente: {e_}", 500)

        for p in resultado["pasos"]:
            p["detalle"] = p["detalle"].replace("en memoria del servidor", "en tu computadora")
        resultado["pasos"].insert(0, {
            "paso": "Descarga", "ok": True,
            "detalle": f"Del servidor central llegaron solo los .bin: "
                       f"{len(doc_cifrado)} B + {len(clave_env)} B + {len(firma)} B."})

        salida = {
            "ok": True, "estado": resultado["estado"], "pasos": resultado["pasos"],
            "expediente": e,
            "huella_ecdsa_emisor": e["huella_ecdsa_emisor"],
        }
        if modo_demo and resultado["estado"] == "valido":
            salida["traza"] = resultado.get("traza", [])
        if resultado["estado"] == "valido":
            doc = resultado["documento_bytes"]
            central.post(f"/api/expedientes/{exp_id}/leido")
            salida.update(documento_base64=base64.b64encode(doc).decode("ascii"),
                          sha256=hashlib.sha256(doc).hexdigest(), bytes=len(doc),
                          nombre_archivo=e["nombre_archivo"], tipo_mime=e["tipo_mime"])
        return jsonify(salida)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Cliente local del médico (cifrado de extremo a extremo).")
    parser.add_argument("--servidor", required=True,
                        help="URL del servidor central, ej. https://192.168.1.50:5050")
    parser.add_argument("--puerto", type=int, default=8001,
                        help="Puerto local para tu navegador (default 8001).")
    parser.add_argument("--huella-servidor", default=None,
                        help="Huella SHA-256 del certificado del central (la que imprime al arrancar).")
    args = parser.parse_args()

    try:
        huella = resolver_huella(args.servidor, args.huella_servidor)
    except (ErrorConexion, OSError) as e:
        raise SystemExit(f"\nERROR: {e}")
    if args.servidor.startswith("http://"):
        print("\n  ⚠  Conexión SIN HTTPS con el central: los .bin siguen cifrados, pero tu")
        print("     contraseña de LOGIN y la cookie viajan en claro. Úsalo solo en la misma PC.")

    central = ServidorCentral(args.servidor, huella)
    print("=" * 74)
    print("  CLIENTE LOCAL del médico — cifrado de extremo a extremo")
    print(f"  Abre en tu navegador:  http://127.0.0.1:{args.puerto}")
    print(f"  Servidor central:      {args.servidor}")
    print("  Tus .pem privados, contraseñas y documentos en claro NO salen de esta computadora.")
    print("  Al servidor central viajan los 3 archivos .bin y los datos del envío")
    print("  (destinatario, nombre y tipo de archivo).")
    print("=" * 74)
    # 127.0.0.1: nadie más en la red puede usar este programa.
    crear_cliente(central, puerto=args.puerto).run(host="127.0.0.1", port=args.puerto, debug=False)
