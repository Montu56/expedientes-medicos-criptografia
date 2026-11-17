"""Acceso a SQLite para el servidor central."""
import sqlite3
from contextlib import contextmanager
from pathlib import Path


class BaseDatos:
    def __init__(self, ruta_bd):
        self.ruta = Path(ruta_bd)
        self.ruta.parent.mkdir(parents=True, exist_ok=True)
        with self.sesion() as con:
            esquema = (Path(__file__).parent / "esquema.sql").read_text()
            con.executescript(esquema)

    @contextmanager
    def sesion(self):
        con = sqlite3.connect(self.ruta)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys = ON")
        try:
            yield con
            con.commit()
        finally:
            con.close()

    # ---- Médicos ----
    def insertar_medico(self, usuario, contrasena_hash, nombre, especialidad,
                        clave_publica_ecdsa, clave_publica_rsa):
        with self.sesion() as con:
            cur = con.execute(
                "INSERT INTO Medicos(usuario, contrasena_hash, nombre, especialidad, "
                "clave_publica_ecdsa, clave_publica_rsa) VALUES (?, ?, ?, ?, ?, ?)",
                (usuario, contrasena_hash, nombre, especialidad,
                 clave_publica_ecdsa, clave_publica_rsa),
            )
            return cur.lastrowid

    def medico_por_usuario(self, usuario):
        with self.sesion() as con:
            r = con.execute("SELECT * FROM Medicos WHERE usuario = ?", (usuario,)).fetchone()
            return dict(r) if r else None

    def medico(self, medico_id):
        with self.sesion() as con:
            r = con.execute("SELECT * FROM Medicos WHERE id = ?", (medico_id,)).fetchone()
            return dict(r) if r else None

    def listar_medicos(self, excepto_id=None):
        with self.sesion() as con:
            if excepto_id is None:
                filas = con.execute("SELECT id, usuario, nombre, especialidad FROM Medicos ORDER BY nombre").fetchall()
            else:
                filas = con.execute(
                    "SELECT id, usuario, nombre, especialidad FROM Medicos "
                    "WHERE id <> ? ORDER BY nombre", (excepto_id,)
                ).fetchall()
            return [dict(f) for f in filas]

    # ---- Expedientes ----
    def crear_expediente(self, emisor_id, receptor_id, nombre_archivo, tipo_mime, guardar_archivos):
        """Inserta la fila; luego llama a `guardar_archivos(expediente_id)` que debe
        devolver (ruta_doc, ruta_clave, ruta_firma) relativas al dir de datos.
        Si algo falla, se hace rollback."""
        with self.sesion() as con:
            cur = con.execute(
                "INSERT INTO Expedientes(emisor_id, receptor_id, nombre_archivo, tipo_mime, "
                "ruta_documento_cifrado, ruta_clave_aes_envuelta, ruta_firma) "
                "VALUES (?, ?, ?, ?, '', '', '')",
                (emisor_id, receptor_id, nombre_archivo, tipo_mime),
            )
            exp_id = cur.lastrowid
            try:
                r_doc, r_clv, r_fir = guardar_archivos(exp_id)
            except Exception:
                con.execute("DELETE FROM Expedientes WHERE id = ?", (exp_id,))
                raise
            con.execute(
                "UPDATE Expedientes SET ruta_documento_cifrado=?, ruta_clave_aes_envuelta=?, "
                "ruta_firma=? WHERE id=?",
                (r_doc, r_clv, r_fir, exp_id),
            )
            return exp_id

    def expediente(self, expediente_id):
        with self.sesion() as con:
            r = con.execute("SELECT * FROM Expedientes WHERE id = ?", (expediente_id,)).fetchone()
            return dict(r) if r else None

    def recibidos(self, receptor_id):
        with self.sesion() as con:
            filas = con.execute(
                "SELECT e.*, m.nombre AS emisor_nombre, m.usuario AS emisor_usuario "
                "FROM Expedientes e JOIN Medicos m ON m.id = e.emisor_id "
                "WHERE e.receptor_id = ? ORDER BY e.fecha DESC",
                (receptor_id,),
            ).fetchall()
            return [dict(f) for f in filas]

    def enviados(self, emisor_id):
        with self.sesion() as con:
            filas = con.execute(
                "SELECT e.*, m.nombre AS receptor_nombre, m.usuario AS receptor_usuario "
                "FROM Expedientes e JOIN Medicos m ON m.id = e.receptor_id "
                "WHERE e.emisor_id = ? ORDER BY e.fecha DESC",
                (emisor_id,),
            ).fetchall()
            return [dict(f) for f in filas]

    def marcar_leido(self, expediente_id):
        with self.sesion() as con:
            con.execute("UPDATE Expedientes SET leido = 1 WHERE id = ?", (expediente_id,))
