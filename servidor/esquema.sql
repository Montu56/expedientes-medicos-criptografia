-- Esquema de la base de datos del servidor central.
-- El servidor SOLO guarda claves PÚBLICAS y los 3 archivos .bin ya protegidos.

CREATE TABLE IF NOT EXISTS Medicos (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario               TEXT    NOT NULL UNIQUE,
    contrasena_hash       TEXT    NOT NULL,
    nombre                TEXT    NOT NULL,
    especialidad          TEXT    NOT NULL,
    clave_publica_ecdsa   TEXT    NOT NULL,          -- PEM, para verificar firmas
    clave_publica_rsa     TEXT    NOT NULL,          -- PEM, para que otros envuelvan K_AES
    fecha_registro        TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS Expedientes (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    emisor_id                 INTEGER NOT NULL REFERENCES Medicos(id),
    receptor_id               INTEGER NOT NULL REFERENCES Medicos(id),
    nombre_archivo            TEXT    NOT NULL,
    tipo_mime                 TEXT    NOT NULL,
    ruta_documento_cifrado    TEXT    NOT NULL,      -- documento_cifrado.bin
    ruta_clave_aes_envuelta   TEXT    NOT NULL,      -- clave_aes_envuelta.bin
    ruta_firma                TEXT    NOT NULL,      -- firma_documento.bin
    fecha                     TEXT    NOT NULL DEFAULT (datetime('now')),
    leido                     INTEGER NOT NULL DEFAULT 0,
    CHECK (emisor_id <> receptor_id)
);

CREATE INDEX IF NOT EXISTS ix_expedientes_receptor ON Expedientes(receptor_id);
CREATE INDEX IF NOT EXISTS ix_expedientes_emisor   ON Expedientes(emisor_id);
