// Cloudflare Pages Worker — proxy de portadas (/img-proxy?url=...)
//
// Las portadas vienen de ~60 sitios distintos y de acortadores de enlaces (goo.su, n9.cl, ...)
// que redirigen a cualquier host, así que una lista blanca de destinos no es viable.
// En su lugar se cierra el abuso por otros lados:
//   1. Solo responde a peticiones hechas por este mismo sitio (no es un proxy público).
//   2. Cada salto de redirección se valida: solo http/https, sin IPs, sin hosts internos,
//      sin puertos distintos del estándar, sin credenciales en la URL.
//   3. Límites de saltos, tiempo y tamaño; solo imágenes (sin SVG).

const MAX_REDIRECTS = 5;
const MAX_BYTES = 8 * 1024 * 1024; // 8 MB
const TIMEOUT_MS = 10000;
const MAX_URL_LENGTH = 2048;

function forbiddenTarget(u) {
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return 'protocolo no permitido';
  if (u.username || u.password) return 'credenciales en la URL';
  if (u.port) return 'puerto no permitido'; // el parser deja vacío el puerto por defecto
  const h = u.hostname.toLowerCase().replace(/\.$/, '');
  if (!h) return 'host vacío';
  if (h.startsWith('[') || h.includes(':')) return 'IPv6 no permitido';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return 'IP no permitida'; // el parser normaliza 2130706433, 0x7f.1, etc.
  if (!h.includes('.')) return 'host sin dominio';
  if (/(^|\.)(localhost|local|internal|lan|intranet|home\.arpa)$/.test(h)) return 'host interno';
  return null;
}

function isSameSiteRequest(request, url) {
  const site = request.headers.get('Sec-Fetch-Site');
  if (site) return site === 'same-origin';
  // Navegadores sin Fetch Metadata: caer a Referer
  const ref = request.headers.get('Referer');
  if (!ref) return false;
  try { return new URL(ref).host === url.host; } catch { return false; }
}

function deny(status, msg) {
  return new Response(msg, { status, headers: { 'Cache-Control': 'no-store' } });
}

async function fetchFollowingSafely(startUrl) {
  let current = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const problem = forbiddenTarget(current);
    if (problem) return { error: deny(403, 'Destino no permitido') };
    const res = await fetch(current.toString(), {
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; ImageProxy/1.0)', 'Referer': '' },
    });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('Location');
      if (!loc) return { error: deny(502, 'Redirección inválida') };
      try { current = new URL(loc, current); } catch { return { error: deny(502, 'Redirección inválida') }; }
      continue;
    }
    return { res };
  }
  return { error: deny(508, 'Demasiadas redirecciones') };
}

function limitBytes(body, max) {
  let seen = 0;
  return body.pipeThrough(new TransformStream({
    transform(chunk, controller) {
      seen += chunk.byteLength;
      if (seen > max) { controller.error(new Error('too large')); return; }
      controller.enqueue(chunk);
    },
  }));
}

// ---------------------------------------------------------------------------------------------
// /api/personas — lista de personas (empleados de RR. HH. + estudiantes 2°–12°) de la intranet.
// El navegador NO habla con la intranet: pregunta aquí; este servidor comprueba que quien pregunta sea
// administrador de la biblioteca (sesión válida de Supabase + correo autorizado) y entonces pide la lista
// a la intranet con una clave compartida (variable secreta BIBLIOTECA_KEY, igual en los dos proyectos).
// Variables: BIBLIOTECA_KEY (secreta) e INTRANET_URL (opcional; por defecto https://intranet-cth.pages.dev).
// ---------------------------------------------------------------------------------------------
const SB_URL = 'https://qovdxtlkapolxhboqkgb.supabase.co';
const SB_KEY = 'sb_publishable_dKesSaswxpWWCyPHK7W_cw_05m1vOLj'; // clave pública (la misma del sitio)
const ADMIN_EMAILS = ['pipe@theodoro.edu.co', 'bibliotecacth@theodoro.edu.co'];
const PERSONAS_TTL = 600; // segundos en caché del servidor

function jsonOut(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff' },
  });
}

async function adminEmail(request) {
  const m = /^Bearer\s+(\S+)$/i.exec(request.headers.get('Authorization') || '');
  if (!m) return null;
  try {
    const r = await fetch(`${SB_URL}/auth/v1/user`, {
      headers: { apikey: SB_KEY, Authorization: `Bearer ${m[1]}` },
      signal: AbortSignal.timeout(6000),
    });
    if (!r.ok) return null;
    const u = await r.json();
    const email = String(u && u.email || '').toLowerCase();
    return ADMIN_EMAILS.includes(email) ? email : null;
  } catch { return null; }
}

async function handlePersonas(request, env, url) {
  if (request.method !== 'GET') return jsonOut(405, { ok: false, error: 'Method not allowed' });
  if (!isSameSiteRequest(request, url)) return jsonOut(403, { ok: false, error: 'Forbidden' });
  if (!(await adminEmail(request))) return jsonOut(401, { ok: false, error: 'No autorizado' });
  if (!env.BIBLIOTECA_KEY) return jsonOut(503, { ok: false, error: 'no_configurado' });

  const cache = caches.default;
  const cacheKey = new Request('https://cache.bibliotecacth.internal/personas-v3');
  let body = null;
  try { const hit = await cache.match(cacheKey); if (hit) body = await hit.text(); } catch (_) {}
  if (!body) {
    try {
      const base = String(env.INTRANET_URL || 'https://intranet-cth.pages.dev').replace(/\/+$/, '');
      const r = await fetch(`${base}/api/personas-biblioteca`, {
        headers: { 'X-Biblioteca-Key': env.BIBLIOTECA_KEY, Accept: 'application/json' },
        signal: AbortSignal.timeout(9000),
      });
      if (!r.ok) return jsonOut(502, { ok: false, error: 'intranet_' + r.status });
      body = await r.text();
      const j = JSON.parse(body);
      if (!j || !Array.isArray(j.personas)) return jsonOut(502, { ok: false, error: 'respuesta_invalida' });
      try { await cache.put(cacheKey, new Response(body, { headers: { 'Cache-Control': `max-age=${PERSONAS_TTL}`, 'Content-Type': 'application/json' } })); } catch (_) {}
    } catch (e) { return jsonOut(502, { ok: false, error: 'intranet_no_responde' }); }
  }
  return new Response(body, {
    status: 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff' },
  });
}

// ---------------------------------------------------------------------------------------------
// /api/chromebooks — Chromebooks de la biblioteca (equipos BIB-nn de Gestión TI en la intranet).
// GET lista; POST { accion:'crear'|'devolver', ... }. Mismo esquema de seguridad que /api/personas: mismo sitio,
// sesión de administrador de la biblioteca y clave compartida hacia la intranet. El correo y el nombre de quien
// registra salen de la sesión verificada, nunca del navegador.
// ---------------------------------------------------------------------------------------------
// Nombre de cada administrador, en el mismo orden de ADMIN_EMAILS (Felipe González, Mariza Velásquez).
const NOMBRES_ADMIN = { [ADMIN_EMAILS[0]]: 'Felipe González', [ADMIN_EMAILS[1]]: 'Mariza Velásquez' };

async function handleChromebooks(request, env, url) {
  if (request.method !== 'GET' && request.method !== 'POST') return jsonOut(405, { ok: false, error: 'Method not allowed' });
  if (!isSameSiteRequest(request, url)) return jsonOut(403, { ok: false, error: 'Forbidden' });
  const quien = await adminEmail(request);
  if (!quien) return jsonOut(401, { ok: false, error: 'No autorizado' });
  if (!env.BIBLIOTECA_KEY) return jsonOut(503, { ok: false, error: 'no_configurado' });
  const base = String(env.INTRANET_URL || 'https://intranet-cth.pages.dev').replace(/\/+$/, '');
  const init = { headers: { 'X-Biblioteca-Key': env.BIBLIOTECA_KEY, Accept: 'application/json' }, signal: AbortSignal.timeout(12000) };
  if (request.method === 'POST') {
    let b;
    try { b = await request.json(); } catch (_) { return jsonOut(400, { ok: false, error: 'Datos inválidos' }); }
    if (!b || typeof b !== 'object' || Array.isArray(b)) return jsonOut(400, { ok: false, error: 'Datos inválidos' });
    if (!['crear', 'devolver', 'solicitar_firma', 'reenviar_firma', 'cancelar_firma'].includes(b.accion)) return jsonOut(400, { ok: false, error: 'Acción desconocida' });
    b.registrado_por = quien;
    b.registrado_por_nombre = NOMBRES_ADMIN[quien] || quien;
    init.method = 'POST';
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(b);
  }
  try {
    const r = await fetch(`${base}/api/chromebooks-biblioteca`, init);
    const texto = await r.text();
    let j = null;
    try { j = JSON.parse(texto); } catch (_) {}
    if (!j) return jsonOut(502, { ok: false, error: 'respuesta_invalida' });
    // Los avisos de la intranet (faltan datos, equipo ocupado…) se muestran tal cual; los fallos de clave no se detallan.
    if (r.status === 401 || r.status === 503) return jsonOut(502, { ok: false, error: 'intranet_' + r.status });
    return jsonOut(r.status, j);
  } catch (e) { return jsonOut(502, { ok: false, error: 'intranet_no_responde' }); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/api/personas') return handlePersonas(request, env, url);
    if (url.pathname === '/api/chromebooks') return handleChromebooks(request, env, url);

    if (url.pathname !== '/img-proxy') {
      // Todo lo demás: comportamiento normal de Pages
      return env.ASSETS.fetch(request);
    }

    if (request.method !== 'GET' && request.method !== 'HEAD') return deny(405, 'Method not allowed');
    if (!isSameSiteRequest(request, url)) return deny(403, 'Forbidden');

    const raw = url.searchParams.get('url');
    if (!raw) return deny(400, 'Missing url');
    if (raw.length > MAX_URL_LENGTH) return deny(414, 'URL too long');

    let target;
    try { target = new URL(raw); } catch { return deny(400, 'Invalid url'); }

    try {
      const { res, error } = await fetchFollowingSafely(target);
      if (error) return error;

      const contentType = (res.headers.get('content-type') || '').toLowerCase();
      if (!contentType.startsWith('image/') || contentType.includes('svg')) return deny(422, 'Not an allowed image');

      const len = Number(res.headers.get('content-length') || 0);
      if (len > MAX_BYTES) return deny(413, 'Image too large');
      if (!res.ok || !res.body) return deny(502, 'Upstream error');

      return new Response(limitBytes(res.body, MAX_BYTES), {
        status: 200,
        headers: {
          'Content-Type': contentType,
          'Cache-Control': 'public, max-age=86400',
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': "default-src 'none'; sandbox",
          'Cross-Origin-Resource-Policy': 'same-origin',
        },
      });
    } catch (e) {
      return deny(502, 'Proxy error');
    }
  },
};
