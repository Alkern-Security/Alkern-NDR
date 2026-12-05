'use strict';
// Routes that need no network: status, host check, method guard, static files.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { handle, STATIC } = require('../server.js');

let server;
let base;
test.before(async () => {
  server = http.createServer(handle);
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

const get = (p, headers = {}) => new Promise((resolve, reject) => {
  http.get(base + p, { headers }, res => {
    let body = '';
    res.on('data', c => { body += c; });
    res.on('end', () => resolve({ status: res.statusCode, body, headers: res.headers }));
  }).on('error', reject);
});

test('status never contains the ExtraHop key, client secret or intel keys', async () => {
  const r = await get('/api/status');
  assert.strictEqual(r.status, 200);
  const j = JSON.parse(r.body);
  assert.ok('eh' in j && 'configured' in j.eh);
  for (const k of ['EH_API_KEY', 'EH_CLIENT_SECRET', 'VT_API_KEY', 'ABUSEIPDB_API_KEY', 'OTX_API_KEY']) {
    if (process.env[k]) assert.ok(!r.body.includes(process.env[k]), `${k} leaked`);
  }
});

test('foreign Host header is refused (DNS rebinding)', async () => {
  assert.strictEqual((await get('/api/status', { Host: 'evil.example' })).status, 403);
});

test('ExtraHop routes are GET only', async () => {
  const status = await new Promise((resolve, reject) => {
    const req = http.request(base + '/api/eh/detections', { method: 'POST', headers: { 'Content-Type': 'application/json' } }, res => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end('{}');
  });
  assert.strictEqual(status, 405);
});

test('every static file exists and index.html loads only served files', async () => {
  for (const f of new Set(Object.values(STATIC))) assert.ok(fs.existsSync(path.join(__dirname, '..', f)), `${f} missing`);
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'next', 'index.html'), 'utf8');
  for (const [, src] of html.matchAll(/(?:src|href)="(\/next\/[^"?]+)/g)) assert.ok(STATIC[src], `${src} not served`);
  assert.strictEqual((await get('/next/app.js')).status, 200);
  assert.strictEqual((await get('/')).status, 200);
  assert.strictEqual((await get('/.env')).status, 404);
  assert.strictEqual((await get('/certs/extrahop.pem')).status, 404);
  assert.strictEqual((await get('/web/src/main.tsx')).status, 404);
});
