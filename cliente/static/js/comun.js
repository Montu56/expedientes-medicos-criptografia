// Utilidades compartidas por todas las páginas del frontend.

async function api(ruta, opciones = {}) {
  let r;
  try {
    r = await fetch(ruta, { credentials: "same-origin", ...opciones });
  } catch (_) {
    throw new Error("No se pudo conectar con la aplicación. Verifica que siga abierta en tu computadora.");
  }
  let datos = {};
  try { datos = await r.json(); } catch (_) {}
  if (r.status === 401 && ruta !== "/api/login") {
    location.href = "/index.html";
    throw new Error("Sesión expirada");
  }
  if (!r.ok || datos.ok === false) {
    throw new Error(datos.error || `Error ${r.status}`);
  }
  return datos;
}

function mostrarMensaje(el, texto, tipo = "error") {
  el.textContent = texto;
  el.className = `mensaje visible ${tipo}`;
}
function ocultarMensaje(el) { el.className = "mensaje"; }

function escapar(txt) {
  const div = document.createElement("div");
  div.textContent = txt ?? "";
  return div.innerHTML;
}

function base64ABytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function formatearFecha(iso) {
  if (!iso) return "";
  // La fecha de SQLite viene en UTC sin tz, interpretarla como UTC y mostrar en local.
  const d = new Date(iso.replace(" ", "T") + "Z");
  return d.toLocaleString("es-MX", { dateStyle: "medium", timeStyle: "short" });
}

// ---------------------------------------------------------------------------
// Íconos (SVG en línea, sin dependencias externas: funciona sin internet)
// ---------------------------------------------------------------------------
const ICONOS = {
  bandeja:   '<path d="M3 13h4l2 3h6l2-3h4"/><path d="M5 5h14l2 8v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-5z"/>',
  enviar:    '<path d="M22 2 11 13"/><path d="M22 2 15 22l-4-9-9-4z"/>',
  perfil:    '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
  documento: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/><path d="M9 13h6M9 17h4"/>',
  candado:   '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  escudo:    '<path d="M12 3 4 6v6c0 5 3.4 8.6 8 10 4.6-1.4 8-5 8-10V6z"/><path d="m9 12 2 2 4-4"/>',
  firma:     '<path d="M3 17c3-3 4-9 7-9s-1 9 2 9 3-4 5-4 2 3 4 3"/><path d="M3 21h18"/>',
  ojo_no:    '<path d="M3 3l18 18"/><path d="M10.6 6.1A10 10 0 0 1 12 6c6 0 9.5 6 9.5 6a17 17 0 0 1-3.1 3.6M6.4 7.6C4 9.2 2.5 12 2.5 12S6 18 12 18a9 9 0 0 0 4-.9"/><path d="M9.9 10a3 3 0 0 0 4.1 4.1"/>',
  llave:     '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14 9l2 2"/>',
  check:     '<path d="m5 12 5 5L20 7"/>',
  equis:     '<path d="M6 6l12 12M18 6 6 18"/>',
  alerta:    '<path d="M12 3 2 21h20z"/><path d="M12 10v5M12 18h.01"/>',
  salir:     '<path d="M15 4h4a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-4"/><path d="M10 17l5-5-5-5M15 12H3"/>',
};
function icono(nombre, clase = "ico") {
  return `<svg class="${clase}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" ` +
         `stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONOS[nombre] || ""}</svg>`;
}

let _idLogo = 0;
/** Logo: escudo con cruz médica (diseño propio). */
function logo(tam = 32) {
  const id = "lg" + (++_idLogo);
  return `<svg width="${tam}" height="${tam}" viewBox="0 0 32 32" aria-hidden="true">
    <defs><linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#2DD4BF"/><stop offset="1" stop-color="#0E7C86"/></linearGradient></defs>
    <path d="M16 2.5 27 6.5v8.6c0 7-4.6 12.3-11 14.4C9.6 27.4 5 22.1 5 15.1V6.5z" fill="url(#${id})"/>
    <path d="M16 2.5 27 6.5v8.6c0 7-4.6 12.3-11 14.4z" fill="#000" opacity=".08"/>
    <path d="M14 9.5h4v4h4v4h-4v4h-4v-4h-4v-4h4z" fill="#fff"/></svg>`;
}

/** Fondo decorativo de página completa: cruces médicas, anillos, ondas y electrocardiograma. */
function fondoDecorativo() {
  if (document.querySelector(".fondo-deco")) return;
  const capa = document.createElement("div");
  capa.className = "fondo-deco";
  capa.setAttribute("aria-hidden", "true");
  capa.innerHTML = `<svg viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice">
    <defs>
      <pattern id="fd-cruces" width="56" height="56" patternUnits="userSpaceOnUse">
        <path d="M25 20h6v5h5v6h-5v5h-6v-5h-5v-6h5z" fill="#5EEAD4" opacity=".10"/>
      </pattern>
      <radialGradient id="fd-brillo1" cx=".5" cy=".5" r=".5">
        <stop offset="0" stop-color="#2DD4BF" stop-opacity=".60"/><stop offset="1" stop-color="#2DD4BF" stop-opacity="0"/>
      </radialGradient>
      <radialGradient id="fd-brillo2" cx=".5" cy=".5" r=".5">
        <stop offset="0" stop-color="#38BDF8" stop-opacity=".45"/><stop offset="1" stop-color="#38BDF8" stop-opacity="0"/>
      </radialGradient>
      <linearGradient id="fd-onda" x1="0" x2="1">
        <stop offset="0" stop-color="#5EEAD4" stop-opacity="0"/><stop offset=".5" stop-color="#5EEAD4" stop-opacity=".75"/>
        <stop offset="1" stop-color="#38BDF8" stop-opacity="0"/>
      </linearGradient>
    </defs>
    <rect width="1440" height="900" fill="url(#fd-cruces)"/>

    <circle cx="1290" cy="110" r="420" fill="url(#fd-brillo1)"/>
    <circle cx="120"  cy="820" r="380" fill="url(#fd-brillo2)"/>

    <circle cx="1290" cy="110" r="250" fill="none" stroke="#5EEAD4" stroke-opacity=".45" stroke-width="2.5"/>
    <circle cx="1290" cy="110" r="175" fill="none" stroke="#5EEAD4" stroke-opacity=".35" stroke-width="2" stroke-dasharray="8 12"/>
    <circle cx="1290" cy="110" r="105" fill="none" stroke="#2DD4BF" stroke-opacity=".30" stroke-width="2"/>

    <circle cx="70" cy="900" r="250" fill="#0E7C86" opacity=".65"/>
    <circle cx="70" cy="900" r="320" fill="none" stroke="#2DD4BF" stroke-opacity=".35" stroke-width="2"/>
    <circle cx="1160" cy="780" r="95" fill="#14B8A6" opacity=".30"/>
    <circle cx="1160" cy="780" r="140" fill="none" stroke="#5EEAD4" stroke-opacity=".30" stroke-width="2"/>
    <circle cx="300" cy="140" r="46" fill="none" stroke="#38BDF8" stroke-opacity=".45" stroke-width="2"/>

    <g fill="#5EEAD4">
      <path d="M210 330h14v14h14v14h-14v14h-14v-14h-14v-14h14z" opacity=".35"/>
      <path d="M1340 470h10v10h10v10h-10v10h-10v-10h-10v-10h10z" opacity=".45"/>
      <path d="M660 840h8v8h8v8h-8v8h-8v-8h-8v-8h8z" opacity=".40"/>
      <path d="M980 640h12v12h12v12h-12v12h-12v-12h-12v-12h12z" opacity=".30"/>
    </g>
    <polygon points="1010,250 1050,227 1090,250 1090,296 1050,319 1010,296" fill="none" stroke="#38BDF8" stroke-opacity=".40" stroke-width="2"/>
    <polygon points="380,560 410,543 440,560 440,594 410,611 380,594" fill="none" stroke="#5EEAD4" stroke-opacity=".40" stroke-width="2"/>

    <path d="M0 700 C 240 640, 420 780, 720 700 S 1180 610, 1440 690" fill="none" stroke="url(#fd-onda)" stroke-width="3"/>
    <path d="M0 740 C 260 690, 460 820, 760 740 S 1200 660, 1440 730" fill="none" stroke="url(#fd-onda)" stroke-width="1.5" opacity=".7"/>
    <path d="M560 470 h150 l22 -58 l28 118 l26 -90 l18 30 h170 l16 -26 l14 26 h140"
          fill="none" stroke="#5EEAD4" stroke-opacity=".70" stroke-width="3" stroke-linejoin="round" stroke-linecap="round"/>
  </svg>`;
  document.body.prepend(capa);
}

const ICONO_PAGINA = { bandeja: "bandeja", enviar: "enviar", perfil: "perfil", expediente: "documento" };

async function iniciarPagina(paginaActiva, iconoTitulo) {
  const sesion = await api("/api/sesion");
  const { medico } = sesion;
  const barra = document.createElement("header");
  barra.className = "barra";
  barra.innerHTML = `
    <div class="barra-interior">
      <div class="marca">${logo(30)}<span>Expedientes Médicos</span></div>
      <nav class="nav">
        <a href="/bandeja.html" class="${paginaActiva === "bandeja" ? "activo" : ""}">${icono("bandeja")}Bandeja</a>
        <a href="/enviar.html"  class="${paginaActiva === "enviar"  ? "activo" : ""}">${icono("enviar")}Enviar</a>
        <a href="/perfil.html"  class="${paginaActiva === "perfil"  ? "activo" : ""}">${icono("perfil")}Mi perfil</a>
      </nav>
      <div class="usuario">
        <span class="avatar">${escapar(iniciales(medico.nombre))}</span>
        <div><strong>${escapar(medico.nombre)}</strong><span>${escapar(medico.especialidad)}</span></div>
      </div>
      <button class="boton-salir" id="salir" title="Cerrar sesión">${icono("salir")}<span>Salir</span></button>
    </div>`;
  document.body.prepend(barra);
  fondoDecorativo();

  // Ícono junto al título de la página
  const h1 = document.querySelector(".card h1");
  if (h1 && !h1.parentElement.classList.contains("encabezado")) {
    const env = document.createElement("div");
    env.className = "encabezado";
    h1.parentElement.insertBefore(env, h1);
    env.innerHTML = `<span class="insignia">${icono(ICONO_PAGINA[iconoTitulo || paginaActiva] || "documento")}</span>`;
    const textos = document.createElement("div");
    env.appendChild(textos);
    textos.appendChild(h1);
    const sub = env.nextElementSibling;
    if (sub && sub.classList.contains("descripcion")) textos.appendChild(sub);
  }

  document.getElementById("salir").addEventListener("click", async () => {
    await api("/api/logout", { method: "POST" });
    location.href = "/index.html";
  });
  return sesion;
}

function iniciales(nombre) {
  const partes = (nombre || "").replace(/^(Dr\.?|Dra\.?)\s+/i, "").split(/\s+/).filter(Boolean);
  return ((partes[0] || "?")[0] + (partes[1] ? partes[1][0] : "")).toUpperCase();
}
