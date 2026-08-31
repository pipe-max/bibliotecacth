# Seguridad — pendientes (bibliotecacth)

Notas de la auditoría de seguridad (cyber-neo, 2026-08-28). Reporte completo con todos
los hallazgos: `~/Desktop/cyber-neo-report-bibliotecacth-2026-08-28.md`.

## ✅ Ya aplicado en este repo (`index.html`)

- Las 6 llamadas GET a `loans-by-title` ahora mandan `&token=${TOKEN_CACHE}` (vacío si
  no hay sesión), para que el backend pueda decidir si devuelve datos completos o no.
- Las 3 tablas de "Registros" que insertaban `nombre`/`grado`/`rol`/`titulo`/`estado`
  en `innerHTML` sin escapar ahora pasan todo por `esc()` (cierra el XSS almacenado).

Estos cambios **no rompen nada por sí solos** — el token viaja vacío hasta que el
Apps Script (abajo) empiece a usarlo.

## ⬜ Pendiente 1 (el más importante): parchar el Apps Script

Esto vive en el editor de Google Apps Script del proyecto, **no en este repo**, así
que hay que pegarlo ahí a mano. Sin esto, cualquiera puede leer u escribir préstamos
sin login llamando directo a la URL — es el hallazgo crítico del reporte (CN-001 /
CN-004).

### 1. Agregar cerca de CONFIG (arriba del todo)

```js
/************* AUTH *************/
const GOOGLE_CLIENT_ID = '518895415463-kutme23g6q7huel5n0uiadvorv3ges5t.apps.googleusercontent.com';
const ALLOWED_EMAILS   = ['pipe@theodoro.edu.co', 'bibliotecacth@theodoro.edu.co'];

// Verifica el ID token de Google contra el propio Google (no confía en el cliente).
// Devuelve el email si es válido, pertenece al client_id correcto y está en la lista
// permitida; devuelve null en cualquier otro caso (token ausente, expirado, falsificado, etc).
function verifyGoogleToken_(idToken){
  const token = _T(idToken);
  if(!token) return null;
  try{
    const resp = UrlFetchApp.fetch(
      'https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(token),
      { muteHttpExceptions: true }
    );
    if(resp.getResponseCode() !== 200) return null;
    const data = JSON.parse(resp.getContentText());
    if(data.aud !== GOOGLE_CLIENT_ID) return null;
    if(data.email_verified !== 'true' && data.email_verified !== true) return null;
    const email = _T(data.email).toLowerCase();
    if(!ALLOWED_EMAILS.includes(email)) return null;
    return email;
  }catch(err){
    return null;
  }
}
```

### 2. Modificar `loansByTitle_` para que oculte los datos personales si no hay token válido

Cambia la firma y el `items.push(...)` así (el resto de la función queda igual):

```js
function loansByTitle_(title, includePII){
  const T = keyTitle_(title);
  const {rows, columns} = readLogFlex_();
  const countByPair = new Map();

  for(const r of rows){
    // ... (sin cambios hasta el items.push)
  }

  const items = [];
  for(const obj of countByPair.values()){
    for(let i = 0; i < obj.active; i++){
      items.push({
        accion   : 'En préstamo',
        borrower : includePII ? obj.borrower  : '',
        rol      : includePII ? obj.rol       : '',
        grado    : includePII ? obj.grado     : '',
        updatedAt: includePII ? obj.updatedAt : ''
      });
    }
  }
  items.sort((a,b) =>
    (b.updatedAt||'').localeCompare(a.updatedAt||'') ||
    (a.borrower||'').localeCompare(b.borrower||'')
  );
  return items;
}
```

Esto mantiene el **conteo** de préstamos activos visible para todos (la disponibilidad
del libro sigue funcionando para visitantes anónimos), pero el nombre/grado/rol del
estudiante solo se devuelve si el llamador probó ser un admin válido.

### 3. Modificar `doGet` — exigir token para ver datos con PII

```js
function doGet(e){
  try{
    const p = (e && e.parameter) || {};
    if(p.ping) return json_({ ok:true, pong:true });

    if(p.action === 'loans-by-title'){
      const title = _T(p.title || p.titulo || '');
      if(!title) return json_({ ok:true, items:[] });
      const authorizedEmail = verifyGoogleToken_(p.token);
      return json_({ ok:true, items: loansByTitle_(title, !!authorizedEmail) });
    }

    if(p.action === 'recent-loans'){
      const authorizedEmail = verifyGoogleToken_(p.token);
      if(!authorizedEmail) return json_({ ok:false, error:'unauthorized' });
      const limit  = Math.max(0, parseInt(p.limit || '0', 10) || 0);
      const unique = String(p.unique || '1') !== '0';
      return json_({ ok:true, items: recentLoans_(limit || 200, unique) });
    }

    if(p.action === 'recomendados'){
      return json_({ ok:true, items: getRecomendados_() }); // no es sensible, queda público
    }

    return json_({ ok:false, error:'unknown action' });
  }catch(err){
    return json_({ ok:false, error: String(err && err.message || err) });
  }
}
```

`recent-loans` alimenta el panel de "Registros" (historial completo), que ya es
admin-only en la UI — con este cambio también lo es en el servidor.

### 4. Modificar `doPost` — exigir token válido para reservar/devolver

```js
function doPost(e){
  try{
    const p = parseBody_(e);
    const action = _N(p.action || '');
    const authorizedEmail = verifyGoogleToken_(p.token);

    if(action === 'reserve'){
      if(!authorizedEmail) return json_({ ok:false, error:'unauthorized' });
      if(!_T(p.title || p.titulo)) return json_({ ok:false, error:'missing title' });
      if(!_T(p.user  || p.usuario || p.estudiante)) return json_({ ok:false, error:'missing user' });
      const res = appendReserveRow_(p);
      try{ updateLibrosForTitle_(res.title); }catch(_){}
      return json_({ ok:true, message:'Reserva registrada' });
    }

    if(action === 'return'){
      if(!authorizedEmail) return json_({ ok:false, error:'unauthorized' });
      if(!_T(p.title || p.titulo)) return json_({ ok:false, error:'missing title' });
      if(!_T(p.user  || p.usuario || p.estudiante)) return json_({ ok:false, error:'missing user' });
      const res = closeLoanRow_(p);
      if(!res.ok) return json_({ ok:false, error: res.error || 'not found' });
      try{ updateLibrosForTitle_(res.title); }catch(_){}
      return json_({ ok:true, message:'Devolución registrada' });
    }

    return json_({ ok:false, error:'unknown action' });
  }catch(err){
    return json_({ ok:false, error: String(err && err.message || err) });
  }
}
```

### 5. Republicar el despliegue

En Apps Script: **Implementar → Administrar implementaciones → editar (lápiz) →
Nueva versión → Implementar**. Guardar el script NO actualiza la URL ya publicada —
hay que crear una nueva versión del deployment para que los cambios tomen efecto en
`WEBAPP_URL`/`LOOKUP_URL`.

`getRecomendados_` y `ping` no contienen datos personales, así que se dejaron
públicas a propósito.

## ⬜ Pendiente 2: cerrar el proxy abierto (`_worker.js`)

`/img-proxy?url=...` hoy acepta cualquier URL, sin lista blanca, sin límite de
tamaño ni de tasa (SSRF, hallazgo CN-003 del reporte). Restringir a los hosts reales
de portadas:

```js
const ALLOWED_HOSTS = new Set(['drive.google.com', 'lh3.googleusercontent.com' /* + los que uses */]);

if (url.pathname === '/img-proxy') {
  const raw = url.searchParams.get('url');
  if (!raw) return new Response('Missing url', { status: 400 });
  let target;
  try { target = new URL(raw); } catch { return new Response('Invalid url', { status: 400 }); }
  if (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) {
    return new Response('Host not allowed', { status: 403 });
  }
  const imgRes = await fetch(target.toString(), { redirect: 'follow' });
  // ...
}
```

También cambiar `'Access-Control-Allow-Origin': '*'` (línea 32) por el dominio real
del sitio, o quitar el header — no hace falta para `<img>` same-origin.

## ⬜ Pendiente 3: headers de seguridad

`netlify.toml` tiene `headers = []` — no hay CSP, X-Frame-Options, HSTS, etc.
(hallazgo CN-005). Agregar algo como:

```toml
[[headers]]
  for = "/*"
  [headers.values]
    Content-Security-Policy = "default-src 'self'; img-src 'self' https: data:; script-src 'self' https://accounts.google.com; style-src 'self' 'unsafe-inline'; frame-src https://accounts.google.com; connect-src 'self' https://script.google.com https://docs.google.com"
    X-Frame-Options = "DENY"
    X-Content-Type-Options = "nosniff"
    Referrer-Policy = "strict-origin-when-cross-origin"
    Strict-Transport-Security = "max-age=63072000; includeSubDomains; preload"
```

Si el sitio corre en Cloudflare Pages en producción (por el `_worker.js`), estos
headers hay que agregarlos también/en su lugar ahí, porque `netlify.toml` no aplica
en ese hosting.

## Orden sugerido para el finde

1. Pendiente 1 (Apps Script) — es el crítico, cierra la fuga de datos de estudiantes.
2. Probar que el sitio sigue funcionando: ver disponibilidad sin login, loguearte y
   ver que "Registros" y los nombres de prestatarios sí aparecen.
3. Pendiente 2 (SSRF) y Pendiente 3 (headers) si queda tiempo — son menos urgentes.
