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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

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
