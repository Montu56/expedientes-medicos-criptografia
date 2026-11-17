/* DIDACTICA_LOCAL_V2: explica valores reales de traza.js en el navegador local.
 * Nunca envía datos, no almacena secretos ni simula cálculos como si fueran reales.
 */
(function () {
  'use strict';
  const escapar = v => String(v == null ? '' : v).replace(/[&<>"']/g,
    ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  const campo = (mapa, nombre) => mapa.get(nombre) || '';
  const formato = valor => `<code style="overflow-wrap:anywhere;word-break:break-word">${escapar(valor)}</code>`;
  const nota = texto => `<p style="line-height:1.6;margin:9px 0">${texto}</p>`;
  const par = (nombre, valor) => `<dt>${escapar(nombre)}</dt><dd class="mono" style="overflow-wrap:anywhere;word-break:break-word">${formato(valor)}</dd>`;
  function grupoDatos(grupo) {
    return new Map((grupo && Array.isArray(grupo.valores) ? grupo.valores : []).map(p => [String(p[0]), String(p[1])]));
  }
  function cuatroBytes(hex) {
    if (typeof hex !== 'string' || !/^[0-9a-f]+$/i.test(hex) || hex.length < 8 || hex.length % 2) return null;
    return Array.from({length: 4}, (_, i) => parseInt(hex.slice(i*2, i*2+2), 16));
  }
  const bits = a => a.map(b => b.toString(2).padStart(8, '0')).join(' ');
  function xorBinario(datos, descifrar) {
    const p = cuatroBytes(campo(datos, 'Bloque 1: P'));
    const anterior = cuatroBytes(campo(datos, 'Bloque 1: IV o C anterior'));
    const x = cuatroBytes(campo(datos, 'Bloque 1: P XOR anterior'));
    if (!p || !anterior || !x) return nota('No se pudieron leer los primeros cuatro bytes de la traza.');
    const verificado = p.every((b, i) => (b ^ anterior[i]) === x[i]);
    const fila = (titulo, valores) => `<div style="display:grid;grid-template-columns:115px 1fr;gap:8px;padding:4px 0"><span>${escapar(titulo)}</span><code style="white-space:pre-wrap;overflow-wrap:anywhere">${bits(valores)}</code></div>`;
    return `<div style="overflow-x:auto;border:1px solid #cbd5e1;border-radius:8px;padding:12px;margin:10px 0">
      <strong>Primeros 4 bytes del bloque 1 (datos reales)</strong>
      <div style="font-size:.85em;margin-top:8px">${fila('P₁',p)}${fila('IV',anterior)}${fila('P₁ ⊕ IV',x)}</div>
      <p style="font-size:.88em">Comprobación de 32 bits: <strong>${verificado ? 'CORRECTA' : 'NO COINCIDE'}</strong>.</p>
    </div>
    ${nota(descifrar
      ? 'Al descifrar: <code>Dₖ(C₁) = P₁ ⊕ IV</code>; después <code>(P₁ ⊕ IV) ⊕ IV = P₁</code>. Los bytes de arriba se reconstruyeron a partir del documento recuperado, no de rondas internas instrumentadas del descifrador.'
      : 'Al cifrar: <code>X₁ = P₁ ⊕ IV</code>, después <code>C₁ = AESₖ(X₁)</code>. Para bloques posteriores se usa el bloque cifrado anterior en lugar del IV.')}`;
  }
  function bloque(titulo, contenido) {
    return `<details open style="border:1px solid #cbd5e1;border-radius:8px;padding:12px;margin:10px 0"><summary><strong>${titulo}</strong></summary>${contenido}</details>`;
  }
  function seccionECDSA(datos, emisor) {
    const h = campo(datos, 'h = entero del SHA-256');
    const r = campo(datos, 'Firma r');
    const s = campo(datos, 'Firma s');
    const w = campo(datos, 'w = s^(-1) mod n');
    const u1 = campo(datos, 'u1 = h*w mod n');
    const u2 = campo(datos, 'u2 = r*w mod n');
    const v = campo(datos, 'v = R.x mod n');
    const eq = campo(datos, 'Comparacion matematica v == r');
    return bloque(emisor ? '1. SHA-256 y firma ECDSA — entender los números' : '5. Verificación ECDSA — cálculo modular',
      nota('SHA-256 transforma los bytes del expediente en un resumen de 256 bits. Después ese resumen se interpreta como un entero <code>h</code>. Los valores largos con <code>0x</code> están en hexadecimal; no son todos hashes.') +
      '<dl class="detalles-dl">' + par('SHA-256 real',campo(datos, 'SHA-256(documento)')) + par('h (entero hexadecimal)',h) + par('Firma r',r) + par('Firma s',s) + '</dl>' +
      nota('La firma original se generó con la biblioteca criptográfica. Para verificarla se utilizan únicamente valores públicos: <code>w = s⁻¹ mod n</code>, <code>u₁ = (h·w) mod n</code>, <code>u₂ = (r·w) mod n</code> y <code>R = u₁G + u₂Q</code>. Finalmente <code>v = Rₓ mod n</code>.') +
      '<dl class="detalles-dl">' + par('w calculado',w) + par('u₁ calculado',u1) + par('u₂ calculado',u2) + par('v calculado',v) + par('¿v = r?',eq) + '</dl>' +
      nota('Interpretación: si <code>v = r</code> y la verificación de la biblioteca es válida, la firma coincide con esos bytes y con la clave pública usada. La identidad del titular de esa clave se comprueba por separado. No se calcula ni revela el nonce secreto de ECDSA.'));
  }
  function seccionAES(datos, descifrar) {
    return bloque(descifrar ? '4. AES-CBC — descifrado explicado en binario' : '2. AES-CBC — XOR explicado en binario',
      nota(`El AES usa bloques de 128 bits (16 bytes). Se muestran solamente cuatro bytes del primer bloque para que el XOR sea legible. El IV real es ${formato(campo(datos,'IV (128 bits)'))}.`) +
      xorBinario(datos, descifrar) +
      nota(`El documento tiene ${formato(campo(datos,'Longitud del documento'))}; padding PKCS7: ${formato(campo(datos,'Padding PKCS7'))}. ${descifrar ? 'Al final se retira el padding validado.' : 'La cifra real se obtuvo de AES; esta vista solo desglosa el XOR, no sus 14 rondas internas.'}`));
  }
  function seccionRSA(datos) {
    return bloque('3. RSA-OAEP — protección de la clave AES',
      nota('Alice cifra el expediente con una clave AES aleatoria y protege esa clave con la pública RSA de Bruno. OAEP codifica primero los 32 bytes de clave AES con SHA-256 y MGF1. Entonces RSA calcula <code>c = mᵉ mod n</code> sobre el bloque OAEP codificado.') +
      '<dl class="detalles-dl">' + par('Exponente e real',campo(datos,'e (exponente publico)')) + par('Longitud de clave AES',campo(datos,'Longitud de K_AES')) + par('Longitud RSA cifrado',campo(datos,'Longitud del resultado RSA')) + '</dl>' +
      nota('Ejemplo **ilustrativo** con números pequeños, NO del expediente: <code>7⁵ mod 33 = 10</code>. La operación real usa un módulo RSA de 3072 bits. La biblioteca no expone el bloque OAEP interno <code>m</code>, por lo que no podemos mostrar esa exponenciación real paso a paso sin instrumentar OAEP.'));
  }
  window.renderizarDidactica = function (traza) {
    if (!Array.isArray(traza) || !traza.length) return '';
    const grupos = traza.map(grupoDatos);
    const enviar = String(traza[0].titulo || '').startsWith('1.');
    let contenido = '';
    if (enviar) {
      if (grupos[0]) contenido += seccionECDSA(grupos[0], true);
      if (grupos[1]) contenido += seccionAES(grupos[1], false);
      if (grupos[2]) contenido += seccionRSA(grupos[2]);
    } else {
      if (grupos[0]) contenido += seccionAES(grupos[0], true);
      if (grupos[1]) contenido += seccionECDSA(grupos[1], false);
    }
    return `<section style="border-top:1px solid #cbd5e1;padding-top:12px;margin-top:16px">
      <h3>Explicación didáctica — operaciones reales e interpretación</h3>
      <p style="font-size:.9em">Vista local de pruebas. No son hashes todos los números hexadecimales; aquí se explican sus cálculos y se distinguen los ejemplos ilustrativos.</p>${contenido}</section>`;
  };
})();
