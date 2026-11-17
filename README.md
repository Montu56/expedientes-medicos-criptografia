# Expedientes Médicos Cifrados — de extremo a extremo (Python)

Sistema para intercambiar expedientes médicos protegidos con criptografía híbrida:
- **ECDSA P-256 + SHA-256** → firma digital (integridad, autenticidad, no-repudio).
- **AES-256-CBC + PKCS7** → cifrado del documento (confidencialidad).
- **RSA-3072 OAEP (SHA-256, MGF1)** → envoltura de la llave AES (compartir seguro).

## 🔒 Qué cambió: la criptografía se mudó a la computadora de cada médico

**La lógica NO cambió.** Los 6 scripts de `scripts_cripto/` y `crypto_servicio.py` son los
mismos. Las páginas web también son las mismas. Lo único que cambió es **DÓNDE se ejecutan**.

**Antes:** el navegador subía al servidor el documento en claro, el `.pem` privado y su
contraseña, y el servidor corría los scripts.

- ❌ Quien escuchara la red (mismo Wi-Fi) veía el documento, el `.pem` privado y la contraseña.
- ❌ El servidor veía el documento y las llaves privadas; había que confiar en que las borrara.

**Ahora:** cada médico corre un **programa local en Python** (`cliente/cliente_local.py`) en
SU computadora. Ese programa usa el mismo `crypto_servicio.py` para correr los mismos scripts,
y al **servidor central** solo le manda los 3 `.bin`.

| | Antes | Ahora |
|---|---|---|
| Pasos 1-3 (firmar, cifrar, envolver) | En el servidor | **En la computadora de Alicia** |
| Pasos 4-5 (descifrar, verificar) | En el servidor | **En la computadora de Bruno** |
| Lo que viaja Alicia → servidor | documento en claro + `.pem` privado + contraseña | **los 3 `.bin`** + destinatario, nombre y tipo de archivo |
| Lo que viaja servidor → Bruno | documento en claro (Base64) | **los 3 `.bin`** + datos del envío |
| `.pem` privados y contraseñas | viajaban al servidor | **nunca salen de la computadora del médico** |
| Red | HTTP | **HTTPS** con huella del certificado fijada |

---

## Arquitectura

```
        COMPUTADORA DE ALICIA                                   COMPUTADORA DE BRUNO
 ┌───────────────────────────────────┐                  ┌───────────────────────────────────┐
 │ navegador → http://127.0.0.1:8001 │                  │ navegador → http://127.0.0.1:8002 │
 │        │ (no sale de la PC)       │                  │        │ (no sale de la PC)       │
 │        ▼                          │                  │        ▼                          │
 │ cliente_local.py                  │                  │ cliente_local.py                  │
 │   crypto_servicio.proteger_paquete│                  │   crypto_servicio.abrir_paquete   │
 │   [1] firmar_documento.py         │                  │   [4] descifrar_documento.py      │
 │   [2] cifrar_documento.py         │                  │   [5] verificar_firma.py          │
 │   [3] proteger_clave_aes.py       │                  │                                   │
 └───────────────┬───────────────────┘                  └───────────────▲───────────────────┘
                 │ solo 3 .bin (HTTPS)                                  │ solo 3 .bin (HTTPS)
                 ▼                                                      │
         ┌────────────────────────────── SERVIDOR CENTRAL ──────────────┴──┐
         │ servidor/app.py: llaves PÚBLICAS + guarda y entrega los 3 .bin   │
         │ No puede leer ni falsificar expedientes: no tiene llaves privadas│
         └──────────────────────────────────────────────────────────────────┘
```

---

## 🧭 Formas de usar el sistema

- **Forma A (real):** una PC levanta el **servidor central**. Cada médico, en SU computadora,
  levanta su **cliente local** apuntando a ese servidor.
- **Forma B (demo en una sola PC):** en la misma computadora se levantan el servidor central
  (5050) y **dos clientes locales**: Alicia en 8001 y Bruno en 8002.

---

# 🍏 Instrucciones para macOS / Linux

## 1. Instalar (una sola vez, en cada computadora)

```bash
cd ~/Downloads/expedientes_medicos
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 2. Validar que todo funciona (opcional pero recomendado)

```bash
python3 prueba_e2e.py
```

Verás **12 pruebas OK**. La prueba arranca un servidor central por HTTPS, dos clientes locales y
una "grabadora" que revisa todo lo que le llega al central: ningún documento en claro, ningún
`.pem` privado y ninguna contraseña de `.pem`.

## 3. Generar las llaves (una sola vez por médico, en SU computadora)

```bash
mkdir -p ~/mis_llaves_alicia
python3 scripts_cripto/firma_cifrado.py --medico alicia --carpeta ~/mis_llaves_alicia
```

## 4. Levantar el servidor central (UNA sola PC)

```bash
cd servidor
python3 app.py --puerto 5050
```

Imprime algo como:

```
  Red:     https://192.168.1.50:5050
  Huella SHA-256 del certificado (cada cliente local la compara la primera vez):
    CD:92:D3:5B:...:09:F5
```

Anota la **URL** y la **huella**.

## 5. Levantar el cliente local (CADA médico, en SU computadora)

Desde la carpeta del proyecto:

```bash
python3 cliente/cliente_local.py --servidor https://192.168.1.50:5050
```

La primera vez te muestra la huella del certificado que recibió:

```
  Primera conexión con 192.168.1.50:5050.
  Huella SHA-256 del certificado que recibí:
    CD:92:D3:5B:...:09:F5
  ¿Coinciden? (s/n):
```

Compárala con la que imprimió el servidor. Si coinciden, escribe `s`. Queda guardada y a partir
de ahí el cliente **solo acepta ese certificado**. También puedes pasarla directamente:
`--huella-servidor CD:92:D3:...`.

Luego abre **`http://127.0.0.1:8001`** en tu navegador.

### Forma B — todo en una sola Mac

```bash
# Terminal 1 — servidor central
cd servidor && python3 app.py --puerto 5050

# Terminal 2 — cliente de Alicia
python3 cliente/cliente_local.py --servidor https://127.0.0.1:5050 --puerto 8001

# Terminal 3 — cliente de Bruno
python3 cliente/cliente_local.py --servidor https://127.0.0.1:5050 --puerto 8002
```

Alicia entra a `http://127.0.0.1:8001` y Bruno a `http://127.0.0.1:8002`.

---

# 🪟 Instrucciones para Windows

Iguales, con `py` en lugar de `python3` y `venv\Scripts\activate`:

```powershell
cd $HOME\Downloads\expedientes_medicos
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
py prueba_e2e.py

# servidor central (una PC)
cd servidor
py app.py --puerto 5050

# cliente local (cada médico, desde la carpeta del proyecto)
py cliente\cliente_local.py --servidor https://IP_DEL_SERVIDOR:5050 --puerto 8001
```

Al levantar el servidor central, Windows preguntará por el acceso a la red → **Permitir**.

---

# 💻 Uso (en `http://127.0.0.1:PUERTO`)

Las páginas tienen un diseño pensado para el médico: sin comandos ni términos técnicos.
Los detalles criptográficos siguen disponibles en el panel plegable **"Detalles técnicos"**.

- **Crear cuenta:** usuario, contraseña, nombre, especialidad y tus **2 llaves públicas**
  (`*_publica_ecdsa.pem` y `*_publica_rsa.pem`). Si eliges por error una llave privada,
  el cliente local la frena antes de que salga.
- **Enviar:** destinatario, expediente, tu llave privada de firma (`*_privada_ecdsa.pem`) y su
  contraseña → **Firmar y enviar**. El cliente local corre los pasos 1-3 en tu computadora y
  sube los 3 `.bin` (con destinatario, nombre y tipo de archivo).
- **Abrir:** en la Bandeja, clic en el expediente, tu llave privada de cifrado (`*_privada_rsa.pem`)
  y su contraseña → **Abrir expediente**. Se muestra 🟢 *Documento auténtico*, 🔴 *Documento
  modificado* o 🟠 *Expediente dañado*. En **Detalles técnicos de la verificación** se ven los
  pasos RSA-OAEP, AES-256-CBC y ECDSA.

## Paleta de colores

| Uso | Color |
|---|---|
| Barra superior / marca | Azul marino `#0B1F33` |
| Acción principal (botones, enlaces, foco) | Verde azulado `#0E7C86` (hover `#0A646C`) |
| Fondo / tarjetas / bordes | `#F4F7FA` / `#FFFFFF` / `#E2E8F0` |
| Texto principal / secundario / tenue | `#0F172A` / `#475569` / `#94A3B8` |
| Éxito / Error / Aviso / Información | `#047857` / `#B91C1C` / `#B45309` / `#0369A1` |

Todo está como variables en `cliente/static/css/estilos.css` (`:root`), así que se cambia en un solo lugar.

## Prueba de alteración (demo al profesor)

En la PC del **servidor central**:

```bash
cd servidor
python3 alterar_expediente.py 1                       # voltea 1 bit del IV
python3 alterar_expediente.py 1 --restaurar
python3 alterar_expediente.py 1 --archivo firma --byte 10
python3 alterar_expediente.py 1 --archivo clave --byte 50
```

Bruno vuelve a abrir el expediente #1 → 🔴 franja roja.

---

# 📂 Qué hace cada archivo

### `scripts_cripto/` — Los 6 scripts (sin cambios)

| Script | Qué hace |
|---|---|
| `firma_cifrado.py` | Genera un par ECDSA + un par RSA para un médico |
| `firmar_documento.py` | ECDSA P-256 + SHA-256 → `firma_documento.bin` |
| `cifrar_documento.py` | AES-256-CBC + IV + PKCS7 → `documento_cifrado.bin` + K_AES |
| `proteger_clave_aes.py` | RSA-OAEP envuelve la K_AES con la pública del receptor |
| `descifrar_documento.py` | RSA-OAEP recupera la K_AES, AES-CBC descifra el documento |
| `verificar_firma.py` | ECDSA valida la firma con la pública del emisor |

### `cliente/` — Programa local del médico (corre en SU computadora)

| Archivo | Para qué |
|---|---|
| `cliente_local.py` | Sirve las páginas en `127.0.0.1`, corre los pasos 1-5 localmente y habla con el central |
| `crypto_servicio.py` | **El mismo puente de antes** (subprocess a los 6 scripts, carpeta temporal que se borra) |
| `conexion.py` | Conexión HTTPS con el central con **huella del certificado fijada** |
| `static/` | **Las mismas páginas** HTML/CSS/JS de antes (solo cambiaron textos) |

### `servidor/` — Servidor central (solo API, ya no toca llaves privadas)

| Archivo | Para qué |
|---|---|
| `app.py` | Login, registro, directorio de llaves públicas, recibir y entregar los 3 `.bin` |
| `tls.py` | Genera el certificado HTTPS autofirmado |
| `db.py`, `esquema.sql` | SQLite (sin cambios) |
| `alterar_expediente.py` | Demostración de detección de alteración (sin cambios) |

---

# 🛡 Qué garantiza el sistema

| Propiedad | Mecanismo |
|---|---|
| **Confidencialidad** | AES-256-CBC; la K_AES solo la desenvuelve el receptor con su RSA privada, **en su computadora** |
| **Integridad** | La firma ECDSA cubre el SHA-256 del documento; un bit alterado → firma inválida |
| **Autenticidad** | Solo la privada ECDSA del emisor produce una firma que verifique con su pública registrada |
| **No repudio** | El emisor firmó con su llave privada; no puede negarlo |
| **El servidor no puede leer los expedientes** | Nunca recibe el documento en claro, la K_AES ni llaves privadas |
| **El servidor no puede falsificar expedientes** | Nunca recibe las llaves privadas ECDSA |
| **Espiar el Wi-Fi no revela el expediente ni las llaves** | El contenido viaja cifrado en los `.bin`, y además todo va por HTTPS |
| **Protección contra suplantación del servidor** | El cliente fija la huella del certificado del central y rechaza otro distinto |
| **El cliente local no es accesible desde la red** | Escucha en `127.0.0.1` y rechaza peticiones de otras páginas web |

---

# 📝 Limitaciones (académicas, aceptables en prototipo)

- **Metadatos en claro para el central:** quién envía a quién, cuándo, y el nombre y tipo del archivo.
- **Llaves públicas servidas por el central:** compara las huellas en "Mi perfil" fuera de banda.
- **Certificado autofirmado:** en producción se usaría uno de una autoridad reconocida. Si el servidor cambia de red (otra IP), regenera el certificado y la huella cambia; el cliente lo avisa.
- **AES-CBC sin autenticación propia** (AES-GCM sería mejor); la firma ECDSA detecta cualquier alteración.
- **La firma no cubre metadatos** (destinatario, fecha, nombre de archivo).
- Sin rotación automática de llaves.

---

# ⚠️ Problemas comunes

### "No hay conexión con el servidor central"
Verifica que el servidor central esté corriendo, la IP y el puerto, que estén en la misma red
Wi-Fi y, en Windows, que se haya permitido el acceso en el firewall.

### "¡El certificado de ... CAMBIÓ desde la última vez!"
Si el servidor cambió de red, es normal: compara la huella nueva que imprime el servidor y
arranca el cliente con `--huella-servidor <huella nueva>`. Si no cambió nada, alguien podría
estar interceptando la conexión.

### "No hay conexión con tu programa local"
Cerraste `cliente_local.py`. Vuelve a levantarlo.

### "La clave privada ECDSA que subiste NO corresponde a la clave pública que registraste"
Elegiste el `.pem` de otro médico.

### "Address already in use"
Usa otro puerto: `--puerto 8005` en el cliente, o `--puerto 5055` en el central.

### "No module named 'flask'" o 'requests'
Activa el entorno virtual.
