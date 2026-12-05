'use strict';
// DEMO=1: every main route answers from the fictional data set, and nothing leaves this machine.
// Every outbound path (sockets, DNS, https, fetch) is trapped before the app loads; only the test's own
// connections to the local server are allowed.
process.env.DEMO = '1';
const test = require('node:test');
const assert = require('node:assert');
const net = require('net');
const dns = require('dns');
const http = require('http');
const https = require('https');

const outbound = [];
const local = h => !h || h === '127.0.0.1' || h === 'localhost' || h === '::1';
const connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
  const o = typeof args[0] === 'object' && args[0] ? args[0] : { port: args[0], host: typeof args[1] === 'string' ? args[1] : undefined };
  if (!o.path && !local(o.host)) { outbound.push(`socket ${o.host}:${o.port}`); throw new Error('network blocked in demo test'); }
  return connect.apply(this, args);
};
for (const fn of ['lookup', 'resolve', 'resolve4', 'resolve6']) {
  const orig = dns[fn];
  dns[fn] = (host, ...rest) => { if (!local(host)) outbound.push(`dns ${host}`); return orig.call(dns, host, ...rest); };
}
https.request = https.get = (u) => { outbound.push(`https ${u}`); throw new Error('network blocked in demo test'); };
globalThis.fetch = async (u) => { outbound.push(`fetch ${u}`); throw new Error('network blocked in demo test'); };

const { handle } = require('../server.js');

let server;
let base;
test.before(async () => {
  server = http.createServer(handle);
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => server.close());

const req = (p, { method = 'GET', body } = {}) => new Promise((resolve, reject) => {
  const r = http.request(base + p, { method, headers: body ? { 'Content-Type': 'application/json' } : {} }, res => {
    let s = '';
    res.on('data', c => { s += c; });
    res.on('end', () => { let json; try { json = JSON.parse(s); } catch { json = null; } resolve({ status: res.statusCode, json }); });
  });
  r.on('error', reject);
  r.end(body ? JSON.stringify(body) : undefined);
});

test('demo: status reports the demo and every source as ready', async () => {
  const { status, json } = await req('/api/status');
  assert.strictEqual(status, 200);
  assert.strictEqual(json.demo, true);
  assert.strictEqual(json.eh.configured, true);
  assert.strictEqual(json.s1.configured, true);
  assert.ok(json.sources.every(s => s.configured));
});

test('demo: dashboard, detections, devices, sync, search and intel answer with data, no network', async () => {
  const dash = (await req('/api/eh/dashboard?days=7')).json;
  assert.ok(dash.total > 30, `dashboard total ${dash.total}`);
  assert.ok(dash.chain.every(c => c.count > 0), 'every attack-chain stage has detections');
  assert.ok(dash.recent.length >= 5 && dash.topVictims.length && dash.topOffenders.length);
  assert.ok(dash.tunedOut > 0, 'the weekly scanner is tuned out');

  const list = (await req('/api/eh/detections?days=30&status=')).json;
  assert.ok(list.total > 100 && list.items.length === 50);
  const top = (await req('/api/eh/detections?days=7&risk=80&status=open')).json.items[0];
  const det = await req(`/api/eh/detections/${top.id}`);
  assert.strictEqual(det.status, 200);
  assert.ok(det.json.description && det.json.related.length && det.json.participants.length);

  const devs = (await req('/api/eh/devices?risky=1')).json;
  assert.ok(devs.items.length > 10 && devs.items[0].detections > 0);
  const all = (await req('/api/eh/devices?days=7&q=ACME-LT')).json;
  assert.ok(all.items.length > 20 && all.items.every(d => /ACME-LT/.test(d.name)));
  const one = await req(`/api/eh/devices/${devs.items[0].id}`);
  assert.strictEqual(one.status, 200);
  assert.ok(one.json.detections.length > 0);
  assert.strictEqual((await req('/api/eh/devices/1')).status, 404);

  const sync = (await req('/api/sync?days=7')).json;
  assert.ok(sync.matched > 40 && sync.ndrOnlyEndpoints >= 3 && sync.silent === 2 && sync.threats === 2 && sync.s1Only > 0);

  const found = (await req('/api/eh/search?q=ACME-SRV-DB01')).json;
  assert.ok(found.devices.length && found.detections.length);
  assert.ok((await req('/api/eh/about')).json.version);

  const intel = (await req('/api/enrich', { method: 'POST', body: { iocs: det.json.iocs.length ? det.json.iocs : ['203.0.113.77'] } })).json;
  assert.ok(intel.results.length && intel.results.every(r => r.sources.every(s => s.status !== 'skipped' && s.status !== 'error')));
  const eicar = (await req('/api/enrich', { method: 'POST', body: { iocs: ['275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'] } })).json;
  assert.strictEqual(eicar.results[0].verdict.label, 'Malicious');

  assert.deepStrictEqual(outbound, []);
});

test('demo: the read-only guard still applies', async () => {
  const eh = require('../extrahop.js');
  assert.throws(() => eh.assertReadOnly('PATCH', '/detections/1'), /read-only/);
  assert.strictEqual((await req('/api/eh/detections', { method: 'POST', body: {} })).status, 405);
});

test('demo: only reserved documentation addresses and example domains', () => {
  const demo = require('../demo.js');
  const text = JSON.stringify([demo.DEVICES, demo.DETECTIONS, demo.AGENTS.map(({ agentVersion, ...a }) => a)]);
  const ips = text.match(/\b\d{1,3}(\.\d{1,3}){3}\b/g) || [];
  const publicIp = ips.filter(ip => !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(ip));
  assert.deepStrictEqual([...new Set(publicIp)], []);
  const domains = [...new Set(text.match(/\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|io)\b/gi) || [])];
  assert.deepStrictEqual(domains.filter(d => !/(^|\.)example\.(com|net|org)$/i.test(d)), []);
});
