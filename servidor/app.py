"""
app.py — SERVIDOR CENTRAL del sistema (solo API).

CIFRADO DE EXTREMO A EXTREMO: el servidor NO hace criptografía con llaves
privadas. Firmar, cifrar, envolver, descifrar y verificar ocurren en la
computadora de cada médico, en el programa local cliente/cliente_local.py,
que usa los mismos 6 scripts de scripts_cripto/ y el mismo crypto_servicio.py.
El servidor central solo:
  * guarda el directorio de llaves PÚBLICAS (tabla Medicos),
  * recibe, guarda y entrega los 3 archivos .bin ya protegidos,
  * controla quién puede descargar qué (login + receptor).

Uso:
    python3 app.py                     # https://0.0.0.0:5050
    python3 app.py --puerto 5051
    python3 app.py --sin-https         # HTTP (los .bin siguen cifrados, pero el login viaja en claro)
"""
import argparse
import hashlib
import os
import secrets
import socket
from functools import wraps
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from flask import Flask, jsonify, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash

from db import BaseDatos

TAMANO_MAX = 10 * 1024 * 1024          # 10 MB por archivo subido
REGEX_USUARIO = r"^[a-z0-9_.-]{3,32}$"

NOMBRE_DOC_CIFRADO    = "documento_cifrado.bin"
NOMBRE_CLAVE_ENVUELTA = "clave_aes_envuelta.bin"
NOMBRE_FIRMA          = "firma_documento.bin"


def crear_app(carpeta_datos=None, puerto=5050, https=False):
    carpeta_datos = Path(carpeta_datos or os.environ.get("SERVIDOR_DATOS")
                         or Path(__file__).parent / "datos").resolve()
    carpeta_datos.mkdir(parents=True, exist_ok=True)
    (carpeta_datos / "almacenamiento").mkdir(exist_ok=True)
    (carpeta_datos / "tmp").mkdir(exist_ok=True)

    ruta_secreto = carpeta_datos / ".clave_sesion"
    if not ruta_secreto.exists():
        ruta_secreto.write_text(secrets.token_hex(32))

    bd = BaseDatos(carpeta_datos / "expedientes.db")

    app = Flask(__name__, static_folder=None)      # solo API: las páginas las sirve el cliente local
    app.config.update(
        SECRET_KEY=ruta_secreto.read_text().strip(),
        MAX_CONTENT_LENGTH=TAMANO_MAX + 2 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_NAME=f"sesion_puerto_{puerto}",   # cookies aisladas por puerto
        SESSION_COOKIE_SECURE=https,                      # la cookie solo viaja por HTTPS
    )

    @app.after_request
    def cabeceras_seguridad(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ========================================================================
    # Utilidades
    # ========================================================================
    def error(mensaje, codigo):
        return jsonify({"ok": False, "error": mensaje}), codigo

    def requiere_sesion(f):
        @wraps(f)
        def envoltura(*args, **kwargs):
            if "medico_id" not in session:
                return error("Debes iniciar sesión.", 401)
            return f(*args, **kwargs)
        return envoltura

    def validar_pem_publica(pem_bytes, tipo_esperado):
        """Acepta solo claves públicas del tipo esperado (ec | rsa)."""
        try:
            texto = pem_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return False, "Archivo no es un PEM válido (no es texto)."
        if "PRIVATE KEY" in texto:
            return False, "No subas tu clave PRIVADA aquí: solo la pública."
        if "PUBLIC KEY" not in texto:
            return False, "El archivo no es una clave pública PEM."
        try:
            k = serialization.load_pem_public_key(pem_bytes)
        except Exception as e:
            return False, f"PEM inválido: {e}"
        if tipo_esperado == "ec":
            from cryptography.hazmat.primitives.asymmetric import ec
            if not isinstance(k, ec.EllipticCurvePublicKey):
                return False, "La clave pública ECDSA debe ser de curva elíptica."
        elif tipo_esperado == "rsa":
            from cryptography.hazmat.primitives.asymmetric import rsa
            if not isinstance(k, rsa.RSAPublicKey):
                return False, "La clave pública RSA debe ser RSA."
        return True, texto

    def huella(pem_texto):
        k = serialization.load_pem_public_key(pem_texto.encode("utf-8"))
        der = k.public_bytes(encoding=serialization.Encoding.DER,
                             format=serialization.PublicFormat.SubjectPublicKeyInfo)
        h = hashlib.sha256(der).hexdigest()[:32].upper()
        return ":".join(h[i:i+4] for i in range(0, 32, 4))

    def carpeta_expediente(exp_id):
        return carpeta_datos / "almacenamiento" / f"expediente_{exp_id:04d}"

    # ========================================================================
    # Inicio, login/registro
    # ========================================================================
    @app.get("/")
    def inicio():
        return jsonify({"ok": True, "servicio": "Servidor central de expedientes médicos (solo API).",
                        "uso": "Cada médico abre su cliente local: python3 cliente/cliente_local.py "
                               "--servidor <URL de este servidor>, y entra a http://127.0.0.1:8001"})

    @app.post("/api/registro")
    def api_registro():
        import re
        usuario = (request.form.get("usuario") or "").strip().lower()
        contrasena = request.form.get("contrasena") or ""
        nombre = (request.form.get("nombre") or "").strip()
        especialidad = (request.form.get("especialidad") or "").strip()
        pub_ecdsa = request.files.get("clave_publica_ecdsa")
        pub_rsa = request.files.get("clave_publica_rsa")

        if not re.fullmatch(REGEX_USUARIO, usuario):
            return error("El usuario debe tener 3-32 caracteres (letras, números, '.', '_', '-').", 400)
        if len(contrasena) < 6:
            return error("La contraseña de login debe tener al menos 6 caracteres.", 400)
        if not nombre or not especialidad:
            return error("Nombre y especialidad son obligatorios.", 400)
        if not pub_ecdsa or not pub_rsa:
            return error("Debes subir TU clave pública ECDSA y TU clave pública RSA (archivos .pem).", 400)

        ok, resultado_ecdsa = validar_pem_publica(pub_ecdsa.read(), "ec")
        if not ok:
            return error(f"Clave pública ECDSA: {resultado_ecdsa}", 400)
        ok, resultado_rsa = validar_pem_publica(pub_rsa.read(), "rsa")
        if not ok:
            return error(f"Clave pública RSA: {resultado_rsa}", 400)

        if bd.medico_por_usuario(usuario):
            return error(f"El usuario '{usuario}' ya está registrado.", 409)

        medico_id = bd.insertar_medico(
            usuario, generate_password_hash(contrasena), nombre, especialidad,
            resultado_ecdsa, resultado_rsa,
        )
        return jsonify({
            "ok": True, "id": medico_id,
            "huella_ecdsa": huella(resultado_ecdsa),
            "huella_rsa":   huella(resultado_rsa),
        })

    @app.post("/api/login")
    def api_login():
        d = request.get_json(silent=True) or {}
        usuario = (d.get("usuario") or "").strip().lower()
        contrasena = d.get("contrasena") or ""
        m = bd.medico_por_usuario(usuario)
        if not m or not check_password_hash(m["contrasena_hash"], contrasena):
            return error("Usuario o contraseña incorrectos.", 401)
        session.clear()
        session.update(medico_id=m["id"], usuario=m["usuario"])
        return jsonify({"ok": True, "medico": {
            "id": m["id"], "usuario": m["usuario"], "nombre": m["nombre"], "especialidad": m["especialidad"],
        }})

    @app.post("/api/logout")
    def api_logout():
        session.clear()
        return jsonify({"ok": True})

    @app.get("/api/sesion")
    @requiere_sesion
    def api_sesion():
        m = bd.medico(session["medico_id"])
        return jsonify({"ok": True, "medico": {
            "id": m["id"], "usuario": m["usuario"], "nombre": m["nombre"], "especialidad": m["especialidad"],
        }, "huella_ecdsa": huella(m["clave_publica_ecdsa"]),
           "huella_rsa":   huella(m["clave_publica_rsa"]),
           # Tu propia pública ECDSA: el cliente local la usa para comprobar que la
           # privada que elijas al enviar es la correcta (sin mandarla aquí).
           "clave_publica_ecdsa": m["clave_publica_ecdsa"]})

    @app.get("/api/medicos")
    @requiere_sesion
    def api_medicos():
        return jsonify({"ok": True, "medicos": bd.listar_medicos(excepto_id=session["medico_id"])})

    @app.get("/api/medicos/<int:medico_id>/clave-rsa")
    @requiere_sesion
    def api_clave_rsa(medico_id):
        """El EMISOR pide la llave PÚBLICA RSA del destinatario para envolver la K_AES
        en su propia computadora."""
        m = bd.medico(medico_id)
        if not m:
            return error("El médico no existe.", 404)
        return jsonify({"ok": True, "medico": {"id": m["id"], "nombre": m["nombre"], "usuario": m["usuario"]},
                        "clave_publica_rsa": m["clave_publica_rsa"],
                        "huella_rsa": huella(m["clave_publica_rsa"])})

    # ========================================================================
    # EMISOR: recibir el paquete YA firmado + cifrado + envuelto en la PC del médico.
    # El servidor jamás ve el documento en claro, la K_AES ni llaves privadas.
    # ========================================================================
    @app.post("/api/enviar")
    @requiere_sesion
    def api_enviar():
        receptor_id = request.form.get("receptor_id", type=int)
        nombre_archivo = (request.form.get("nombre_archivo") or "").strip()[:255]
        tipo_mime = (request.form.get("tipo_mime") or "").strip()[:100] or "application/octet-stream"
        f_doc = request.files.get(NOMBRE_DOC_CIFRADO)
        f_clave = request.files.get(NOMBRE_CLAVE_ENVUELTA)
        f_firma = request.files.get(NOMBRE_FIRMA)

        # Defensa: este endpoint NO acepta nada que parezca una llave privada.
        for campo in request.files:
            if campo not in (NOMBRE_DOC_CIFRADO, NOMBRE_CLAVE_ENVUELTA, NOMBRE_FIRMA):
                return error(f"Campo no permitido: {campo}. Solo se aceptan los 3 .bin.", 400)

        if not receptor_id:
            return error("Selecciona un médico destinatario.", 400)
        if not nombre_archivo:
            return error("Falta el nombre del archivo.", 400)
        if not (f_doc and f_clave and f_firma):
            return error("Faltan archivos del paquete (documento_cifrado, clave_aes_envuelta, firma).", 400)

        doc_cifrado = f_doc.read()
        clave_env = f_clave.read()
        firma = f_firma.read()
        for contenido in (doc_cifrado, clave_env, firma):
            if b"PRIVATE KEY" in contenido:
                return error("Eso parece una llave privada. Nunca la subas al servidor.", 400)

        receptor = bd.medico(receptor_id)
        if not receptor:
            return error("El médico destinatario no existe.", 404)
        if receptor["id"] == session["medico_id"]:
            return error("No puedes enviarte un expediente a ti mismo.", 400)

        # Validaciones de FORMA (el servidor no puede validar el contenido: no tiene llaves).
        if len(doc_cifrado) < 32 or len(doc_cifrado) % 16 != 0 or len(doc_cifrado) > TAMANO_MAX + 32:
            return error("documento_cifrado.bin inválido (debe ser IV de 16 B + múltiplos de 16 B, máx. 10 MB).", 400)
        bytes_rsa = serialization.load_pem_public_key(receptor["clave_publica_rsa"].encode()).key_size // 8
        if len(clave_env) != bytes_rsa:
            return error(f"clave_aes_envuelta.bin debe medir {bytes_rsa} bytes para la RSA del destinatario.", 400)
        if not (8 <= len(firma) <= 80) or firma[0] != 0x30:
            return error("firma_documento.bin no tiene formato DER de ECDSA.", 400)

        def guardar(exp_id):
            cp = carpeta_expediente(exp_id)
            cp.mkdir(parents=True, exist_ok=True)
            (cp / NOMBRE_DOC_CIFRADO).write_bytes(doc_cifrado)
            (cp / NOMBRE_CLAVE_ENVUELTA).write_bytes(clave_env)
            (cp / NOMBRE_FIRMA).write_bytes(firma)
            base = f"almacenamiento/expediente_{exp_id:04d}/"
            return (base + NOMBRE_DOC_CIFRADO, base + NOMBRE_CLAVE_ENVUELTA, base + NOMBRE_FIRMA)

        exp_id = bd.crear_expediente(
            emisor_id=session["medico_id"], receptor_id=receptor_id,
            nombre_archivo=nombre_archivo, tipo_mime=tipo_mime, guardar_archivos=guardar,
        )
        return jsonify({
            "ok": True, "expediente_id": exp_id,
            "mensaje": f"Expediente #{exp_id} enviado a {receptor['nombre']}.",
            "detalle": {
                "firma_bytes":             len(firma),
                "documento_cifrado_bytes": len(doc_cifrado),
                "clave_envuelta_bytes":    len(clave_env),
            },
        }), 201

    # ========================================================================
    # BANDEJAS
    # ========================================================================
    @app.get("/api/recibidos")
    @requiere_sesion
    def api_recibidos():
        return jsonify({"ok": True, "expedientes": bd.recibidos(session["medico_id"])})

    @app.get("/api/enviados")
    @requiere_sesion
    def api_enviados():
        return jsonify({"ok": True, "expedientes": bd.enviados(session["medico_id"])})

    @app.get("/api/expedientes/<int:exp_id>/metadata")
    @requiere_sesion
    def api_expediente_meta(exp_id):
        e = bd.expediente(exp_id)
        if not e:
            return error("No existe.", 404)
        if e["receptor_id"] != session["medico_id"] and e["emisor_id"] != session["medico_id"]:
            return error("No tienes acceso.", 403)
        emisor = bd.medico(e["emisor_id"])
        receptor = bd.medico(e["receptor_id"])
        return jsonify({"ok": True, "expediente": {
            **e,
            "emisor":   {"id": emisor["id"],   "nombre": emisor["nombre"],   "usuario": emisor["usuario"]},
            "receptor": {"id": receptor["id"], "nombre": receptor["nombre"], "usuario": receptor["usuario"]},
            "huella_ecdsa_emisor": huella(emisor["clave_publica_ecdsa"]),
            # Pública: el receptor la necesita para verificar la firma en su computadora.
            "clave_publica_ecdsa_emisor": emisor["clave_publica_ecdsa"],
        }})

    # ========================================================================
    # RECEPTOR: descargar los 3 .bin (se descifran y verifican en SU computadora)
    # ========================================================================
    ARCHIVOS_BIN = {"documento": "ruta_documento_cifrado",
                    "clave": "ruta_clave_aes_envuelta",
                    "firma": "ruta_firma"}

    @app.get("/api/expedientes/<int:exp_id>/bin/<cual>")
    @requiere_sesion
    def api_bin(exp_id, cual):
        if cual not in ARCHIVOS_BIN:
            return error("Archivo desconocido.", 404)
        e = bd.expediente(exp_id)
        if not e:
            return error("No existe.", 404)
        if e["receptor_id"] != session["medico_id"]:
            return error("Solo el receptor puede descargar este expediente.", 403)
        ruta = carpeta_datos / e[ARCHIVOS_BIN[cual]]
        return send_file(ruta, mimetype="application/octet-stream",
                         as_attachment=True, download_name=ruta.name, max_age=0)

    @app.post("/api/expedientes/<int:exp_id>/leido")
    @requiere_sesion
    def api_leido(exp_id):
        e = bd.expediente(exp_id)
        if not e or e["receptor_id"] != session["medico_id"]:
            return error("No tienes acceso.", 403)
        bd.marcar_leido(exp_id)
        return jsonify({"ok": True})

    return app


def ip_local():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Servidor central de expedientes médicos cifrados.")
    parser.add_argument("--puerto", type=int, default=5050)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--sin-https", action="store_true",
                        help="Servir por HTTP. Los .bin siguen cifrados, pero la contraseña de login "
                             "y la cookie viajan en claro. Úsalo solo en la misma PC.")
    args = parser.parse_args()

    usar_https = not args.sin_https
    esquema = "https" if usar_https else "http"
    ssl_context = None
    huella_tls = None
    if usar_https:
        from tls import asegurar_certificado
        ruta_cert, ruta_llave, huella_tls = asegurar_certificado()
        ssl_context = (str(ruta_cert), str(ruta_llave))

    print("=" * 74)
    print("  SERVIDOR CENTRAL de expedientes médicos — cifrado de extremo a extremo")
    print(f"  Local:   {esquema}://127.0.0.1:{args.puerto}")
    if usar_https:
        print(f"  Red:     {esquema}://{ip_local()}:{args.puerto}")
        print("  Huella SHA-256 del certificado (cada cliente local la compara la primera vez):")
        print(f"    {huella_tls}")
    else:
        print("  (Sin HTTPS: el login viaja en claro. Úsalo solo en esta PC.)")
    print(f"  Datos:   {Path(__file__).parent / 'datos'}")
    print("  El servidor NUNCA recibe documentos en claro ni llaves privadas:")
    print("  firmar/cifrar/descifrar/verificar ocurre en el cliente local de cada médico.")
    print("  Médicos: python3 cliente/cliente_local.py --servidor <URL de arriba>")
    print("=" * 74)
    crear_app(puerto=args.puerto, https=usar_https).run(
        host=args.host, port=args.puerto, debug=False, ssl_context=ssl_context)
