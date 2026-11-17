"""Traza local optativa y didactica. No devuelve claves privadas, contrasenas ni AES K.

Solo usar con expedientes ficticios: se muestran bloques de texto claro.
La traza nunca se envia al servidor central.
"""
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Parametros de NIST P-256 / secp256r1 (dominio publico, NO claves secretas).
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = (P - 3)
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (GX, GY)


def _hx(x):
    return hex(x)


def _sumar(p1, p2):
    """Suma afín EC, solo para verificar firmas con datos PUBLICOS."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        if y1 % P == 0:
            return None
        pendiente = ((3 * x1 * x1 + A) * pow(2 * y1, -1, P)) % P
    else:
        pendiente = ((y2 - y1) * pow((x2 - x1) % P, -1, P)) % P
    xr = (pendiente * pendiente - x1 - x2) % P
    yr = (pendiente * (x1 - xr) - y1) % P
    return xr, yr


def _multiplicar(k, punto):
    acumulado = None
    actual = punto
    while k:
        if k & 1:
            acumulado = _sumar(acumulado, actual)
        actual = _sumar(actual, actual)
        k >>= 1
    return acumulado


def _firma(documento, firma, pem_publica_ecdsa):
    publica = serialization.load_pem_public_key(pem_publica_ecdsa)
    if not isinstance(publica, ec.EllipticCurvePublicKey) or not isinstance(publica.curve, ec.SECP256R1):
        raise ValueError('Se esperaba una clave publica ECDSA P-256')
    r, s = decode_dss_signature(firma)
    sha = hashlib.sha256(documento).digest()
    h = int.from_bytes(sha, 'big')
    datos = [
        ('SHA-256(documento)', sha.hex()),
        ('h = entero del SHA-256', _hx(h)),
        ('Orden n de P-256', _hx(N)),
        ('Firma r', _hx(r)),
        ('Firma s', _hx(s)),
    ]
    if not (1 <= r < N and 1 <= s < N):
        datos.append(('Validez', 'r o s fuera de rango'))
        return datos
    w = pow(s, -1, N)
    u1, u2 = (h * w) % N, (r * w) % N
    numeros = publica.public_numbers()
    q = (numeros.x, numeros.y)
    R = _sumar(_multiplicar(u1, G), _multiplicar(u2, q))
    v = (R[0] % N) if R else None
    try:
        publica.verify(firma, documento, ec.ECDSA(hashes.SHA256()))
        verificada_biblioteca = True
    except InvalidSignature:
        verificada_biblioteca = False
    datos.extend([
        ('w = s^(-1) mod n', _hx(w)),
        ('u1 = h*w mod n', _hx(u1)),
        ('u2 = r*w mod n', _hx(u2)),
        ('Q publico: coordenada X', _hx(q[0])),
        ('Q publico: coordenada Y', _hx(q[1])),
        ('R = u1*G + u2*Q; coordenada X', _hx(R[0]) if R else 'Punto en infinito'),
        ('v = R.x mod n', _hx(v) if v is not None else 'No definido'),
        ('Comparacion matematica v == r', 'SI' if v == r else 'NO'),
        ('Verificacion cryptography', 'VALIDA' if verificada_biblioteca else 'INVALIDA'),
    ])
    return datos


def _bloques_cbc(documento, paquete_cifrado, clave_aes=None, max_bloques=2):
    if len(paquete_cifrado) < 32 or (len(paquete_cifrado) - 16) % 16:
        raise ValueError('Estructura AES-CBC invalida')
    iv = paquete_cifrado[:16]
    cifrado = paquete_cifrado[16:]
    relleno = 16 - len(documento) % 16
    padded = documento + bytes([relleno]) * relleno
    info = [
        ('Longitud del documento', f'{len(documento)} bytes'),
        ('Padding PKCS7', f'{relleno} byte(s), valor hexadecimal {relleno:02x}'),
        ('IV (128 bits)', iv.hex()),
        ('Bloques AES-CBC', str(len(cifrado) // 16)),
    ]
    for i in range(min(max_bloques, len(cifrado) // 16)):
        p = padded[i*16:(i+1)*16]
        previo = iv if i == 0 else cifrado[(i-1)*16:i*16]
        x = bytes(a ^ b for a, b in zip(p, previo))
        c = cifrado[i*16:(i+1)*16]
        info.extend([
            (f'Bloque {i+1}: P', p.hex()),
            (f'Bloque {i+1}: IV o C anterior', previo.hex()),
            (f'Bloque {i+1}: P XOR anterior', x.hex()),
            (f'Bloque {i+1}: AES_K(P XOR anterior) = C', c.hex()),
        ])
        if clave_aes is not None:
            enc = Cipher(algorithms.AES(clave_aes), modes.ECB()).encryptor()
            calculado = enc.update(x) + enc.finalize()
            if calculado != c:
                raise ValueError('La comprobacion de AES-CBC no coincide')
            info.append((f'Bloque {i+1}: comprobacion AES', 'COINCIDE con el bloque cifrado'))
    return info


def traza_envio(documento, firma, paquete_cifrado, clave_aes,
                pem_privada_ecdsa, password_ecdsa, pem_publica_rsa):
    privada = serialization.load_pem_private_key(pem_privada_ecdsa, password=password_ecdsa.encode('utf-8'))
    publica_ecdsa = privada.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    rsa_pub = serialization.load_pem_public_key(pem_publica_rsa)
    if not isinstance(rsa_pub, rsa.RSAPublicKey):
        raise ValueError('Se esperaba una clave publica RSA')
    n_e = rsa_pub.public_numbers()
    return [
        {'titulo': '1. SHA-256 y firma ECDSA P-256',
         'nota': 'La firma original fue producida por cryptography. La verificacion matematica usa solo valores publicos; no se muestra el nonce k ni la clave privada d.',
         'valores': _firma(documento, firma, publica_ecdsa)},
        {'titulo': '2. AES-256-CBC y XOR por bloques',
         'nota': 'Bloques reales del expediente de prueba; se comprueba AES_K(P XOR C_prev) = C. No se expone la clave AES.',
         'valores': _bloques_cbc(documento, paquete_cifrado, clave_aes)},
        {'titulo': '3. RSA-3072-OAEP (clave AES envuelta)',
         'nota': 'c = OS2IP(EM)^e mod n; OAEP usa SHA-256 y MGF1. El bloque EM interno no es expuesto por cryptography; no se inventa su valor.',
         'valores': [('n (modulo publico)', _hx(n_e.n)),
                     ('e (exponente publico)', str(n_e.e)),
                     ('Longitud de K_AES', f'{len(clave_aes)*8} bits'),
                     ('Longitud del resultado RSA', '384 bytes para RSA-3072')]},
    ]


def traza_recepcion(documento, firma, paquete_cifrado, pem_publica_ecdsa):
    return [
        {'titulo': '4. Descifrado AES-256-CBC',
         'nota': 'P_i = D_K(C_i) XOR C_(i-1). Se reconstruye P XOR anterior a partir del documento recuperado; NO se muestran claves secretas.',
         'valores': _bloques_cbc(documento, paquete_cifrado)},
        {'titulo': '5. Verificacion matematica ECDSA P-256',
         'nota': 'Comprobacion completa con datos publicos: w=s^-1, u1=h*w, u2=r*w, R=u1G+u2Q, v=R.x mod n.',
         'valores': _firma(documento, firma, pem_publica_ecdsa)},
    ]
