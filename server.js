'use strict';
// Alkern NDR: local server that serves the app, reads ExtraHop RevealX (read-only) and proxies threat intel lookups.
// Credentials are read from .env and never sent to the browser.

const http = require('http');
const fs = require('fs');
const path = require('path');

// .env values take priority over system environment variables of the same name (loaded before the modules read them).
// DEMO=1 skips .env entirely: the demo runs on fictional data (demo.js) and needs no credentials.
if (process.env.DEMO !== '1') try {
  const vars = require('util').parseEnv(fs.readFileSync(path.join(__dirname, '.env'), 'utf8'));
  for (const [k, v] of Object.entries(vars)) if (v) process.env[k] = v;
} catch { /* no .env: fall back to system environment variables */ }
// SentinelOne (Sync page only, read-only agent list): S1_URL / S1_TOKEN from .env; they stay on this server.
if (process.env.S1_URL && process.env.S1_TOKEN) { process.env.NDR_S1_URL = process.env.S1_URL; process.env.NDR_S1_TOKEN = process.env.S1_TOKEN; }

const intel = require('./intel.js');
const eh = require('./extrahop.js');
const s1 = require('./s1.js');
const correlate = require('./correlate.js');
const demo = require('./demo.js');

const VERSION = require('./package.json').version;
const PORT = Number(process.env.PORT) || 3100;
const HOST = process.env.HOST || '127.0.0.1';
// React front end (web/, built with esbuild-wasm), built into public/next/ and committed.
const STATIC = { '/': 'public/next/index.html', '/index.html': 'public/next/index.html', '/next/app.js': 'public/next/app.js', '/next/app.css': 'public/next/app.css' };
const MIME = { '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

function send(res, code, body, type = 'application/json; charset=utf-8') {
  res.writeHead(code, { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Referrer-Policy': 'same-origin' });
  res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

const loopback = HOST === '127.0.0.1' || HOST === 'localhost' || HOST === '::1';

// ExtraHop routes: GET only; each maps to one read in extrahop.js.
const EH_ROUTES = [
  [/^\/api\/eh\/dashboard$/, (q) => eh.dashboard(q)],
  [/^\/api\/eh\/detections$/, (q) => eh.detections(q)],
  [/^\/api\/eh\/detections\/(\d{1,15})$/, (q, m) => eh.detection(Number(m[1]))],
  [/^\/api\/eh\/devices$/, (q) => eh.devices(q)],
  [/^\/api\/eh\/devices\/(\d{1,15})$/, (q, m) => eh.deviceDetail(Number(m[1]))],
  [/^\/api\/eh\/search$/, (q) => eh.search(q)],
  [/^\/api\/eh\/about$/, () => eh.about()],
];

function handle(req, res) {
  // Bound to localhost: reject other Host headers (blocks DNS-rebinding use of your credentials).
  if (loopback && !/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(req.headers.host || '')) return send(res, 403, { error: 'Forbidden host' });
  const url = new URL(req.url, 'http://localhost');

  if (req.method === 'GET' && url.pathname === '/api/status') {
    return send(res, 200, {
      version: VERSION,
      demo: demo.enabled,
      sources: Object.entries(intel.SOURCES).map(([id, s]) => ({ id, name: s.name, configured: intel.hasKey(s), free: !s.key, types: s.types })),
      // Only whether ExtraHop is set up and which console: never the key, client secret or token.
      s1: { configured: s1.configured() },
      eh: { configured: eh.configured(), mode: eh.mode() === 'oauth' ? 'RevealX 360' : eh.mode() ? 'Self-managed' : '', console: eh.configured() ? eh.uiBase() : null },
      vt: intel.vtInfo(),
      cache: { entries: intel.cache.size },
    });
  }

  if (req.method === 'POST' && url.pathname === '/api/cache/clear') {
    // JSON only: a plain form POST from another website (no CORS preflight) cannot clear the cache.
    if (!/application\/json/.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'Expected JSON' });
    intel.cache.clear();
    intel.saveCache();
    return send(res, 200, { ok: true });
  }

  // Sync: every RevealX device against every SentinelOne agent (matched / network only / XDR only). Read-only on both.
  if (url.pathname === '/api/sync') {
    if (req.method !== 'GET') return send(res, 405, { error: 'Method not allowed' });
    if (!eh.configured()) return send(res, 503, { error: 'ExtraHop is not configured: set EH_URL and EH_API_KEY (or EH_CLIENT_ID / EH_CLIENT_SECRET) in .env' });
    if (!s1.configured()) return send(res, 503, { error: 'SentinelOne is not set up: set S1_URL and S1_TOKEN in .env' });
    const days = [1, 7, 30].includes(Number(url.searchParams.get('days'))) ? Number(url.searchParams.get('days')) : 7;
    correlate.sync(days, url.searchParams.get('fresh') === '1').then(d => send(res, 200, d)).catch(e => send(res, e.status || 500, { error: e.message }));
    return;
  }

  if (url.pathname.startsWith('/api/eh/')) {
    if (req.method !== 'GET') return send(res, 405, { error: 'Method not allowed' });
    if (!eh.configured()) return send(res, 503, { error: 'ExtraHop is not configured: set EH_URL and EH_API_KEY (or EH_CLIENT_ID / EH_CLIENT_SECRET) in .env' });
    for (const [re, fn] of EH_ROUTES) {
      const m = url.pathname.match(re);
      if (!m) continue;
      fn(url.searchParams, m).then(data => send(res, 200, data)).catch(e => send(res, e.status || 500, { error: e.message }));
      return;
    }
    return send(res, 404, { error: 'Not found' });
  }

  if (req.method === 'POST' && url.pathname === '/api/enrich') {
    if (!/application\/json/.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'Expected JSON' });
    let body = '';
    req.on('data', c => { body += c; if (body.length > 100000) req.destroy(); });
    req.on('end', async () => {
      try {
        const { iocs, fresh } = JSON.parse(body);
        if (!Array.isArray(iocs)) return send(res, 400, { error: 'iocs must be an array' });
        send(res, 200, await intel.enrich(iocs, fresh === true));
      } catch (e) {
        send(res, 400, { error: e.message });
      }
    });
    return;
  }

  const asset = url.pathname.match(/^\/assets\/([a-z0-9-]+\.(?:png|svg|ico))$/);
  const file = req.method === 'GET' && (STATIC[url.pathname] || (asset && 'assets/' + asset[1]));
  if (!file) return send(res, 404, 'Not found', 'text/plain');
  fs.readFile(path.join(__dirname, file), (err, data) =>
    err ? send(res, err.code === 'ENOENT' ? 404 : 500, 'Not found', 'text/plain') : send(res, 200, data, MIME[path.extname(file)]));
}

// `npm test` requires this file; only `node server.js` starts the server.
if (require.main === module) {
  intel.loadCache();
  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK']) process.on(sig, () => { intel.saveCache(); process.exit(0); });
  const openBrowser = u => {
    if (process.env.OPEN_BROWSER === '1' && process.platform === 'win32') {
      require('child_process').spawn('cmd', ['/c', 'start', '', u], { detached: true, stdio: 'ignore' }).unref();
    }
  };
  const appUrl = `http://${loopback ? 'localhost' : HOST}:${PORT}`;
  http.createServer(handle).on('error', e => {
    if (e.code === 'EADDRINUSE') {
      console.log(`Alkern NDR is already running on port ${PORT}.`);
      openBrowser(appUrl);
      process.exit(0);
    }
    throw e;
  }).listen(PORT, HOST, () => {
    console.log(`Alkern NDR v${VERSION} running at ${appUrl}`);
    if (demo.enabled) console.log('Demo mode: fictional data, no appliance, console or intel source is contacted.');
    else console.log(eh.configured() ? `ExtraHop: ${eh.uiBase()} (${eh.mode() === 'oauth' ? 'RevealX 360' : 'self-managed'}, read-only)` : 'ExtraHop not configured: copy .env.example to .env and fill in EH_URL and the API credential.');
    const on = Object.values(intel.SOURCES).filter(intel.hasKey).map(s => s.name);
    console.log(`Enrichment sources: ${on.join(', ')}`);
    openBrowser(appUrl);
  });
}

module.exports = { handle, STATIC };
