// Representa los calculos recibidos EXCLUSIVAMENTE del cliente local.
// No guarda la traza en localStorage ni la envia al servidor central.
function renderizarTraza(traza) {
  if (!Array.isArray(traza) || traza.length === 0) return '';
  const esc = v => String(v == null ? '' : v).replace(/[&<>"']/g,
    ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  let html = `<section style="margin-top:18px;border-top:1px solid #cbd5e1;padding-top:12px">
    <h3>Traza criptográfica — datos de prueba</h3>
    <p style="font-size:.9em">Los valores son de esta ejecución. Se revelan bloques del documento: usar únicamente expedientes ficticios.</p>`;
  for (const grupo of traza) {
    html += `<details style="margin:10px 0;padding:10px;border:1px solid #cbd5e1;border-radius:8px" open>
       <summary><strong>${esc(grupo.titulo)}</strong></summary>
       <p style="font-size:.88em">${esc(grupo.nota)}</p>
       <dl class="detalles-dl">`;
    for (const par of (grupo.valores || [])) {
      html += `<dt>${esc(par[0])}</dt><dd class="mono" style="overflow-wrap:anywhere;word-break:break-word;white-space:pre-wrap">${esc(par[1])}</dd>`;
    }
    html += '</dl></details>';
  }
  return html + '</section>';
}
