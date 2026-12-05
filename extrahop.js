'use strict';
// ExtraHop RevealX (NDR): read-only REST API client and the views Alkern NDR builds from it.
// Self-managed: EH_API_KEY ("Authorization: ExtraHop apikey=..."). RevealX 360: EH_CLIENT_ID / EH_CLIENT_SECRET
// (OAuth client credentials, POST /oauth2/token, Bearer token valid ~10 minutes). Credentials never reach the browser.

const fs = require('fs');
const https = require('https');
const path = require('path');
const intel = require('./intel.js');
const tuning = require('./tuning.js');
const demo = require('./demo.js');

// Accepts "host", "https://host/" or ".../api/v1"; always talks HTTPS.
const cleanUrl = u => {
  const v = String(u || '').trim().replace(/\/+$/, '').replace(/\/api\/v1$/i, '');
  return !v ? '' : /^https?:\/\//i.test(v) ? v.replace(/^http:/i, 'https:') : `https://${v}`;
};
// DEMO=1: a fictional appliance (demo.js) answers every call; no credential is read and nothing leaves this machine.
const EH = demo.enabled ? { url: demo.CONSOLE, apiKey: 'demo', clientId: '', clientSecret: '', uiUrl: '' } : {
  url: cleanUrl(process.env.EH_URL),
  apiKey: process.env.EH_API_KEY || '',
  clientId: process.env.EH_CLIENT_ID || '',
  clientSecret: process.env.EH_CLIENT_SECRET || '',
  uiUrl: cleanUrl(process.env.EH_UI_URL),
};
if (demo.enabled) tuning._set(demo.TUNING);
const mode = () => (EH.apiKey ? 'apikey' : EH.clientId && EH.clientSecret ? 'oauth' : '');
const configured = () => Boolean(mode() && /^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(EH.url));

// RevealX 360 serves the API on <tenant>.api.cloud.extrahop.com and the console on <tenant>.cloud.extrahop.com.
function uiBase(url = EH.url, override = EH.uiUrl) {
  if (override) return override;
  const m = /^(https:\/\/[^./]+)\.api\.(.+)$/i.exec(url);
  return m ? `${m[1]}.${m[2]}` : url;
}
const detectionLink = id => `${uiBase()}/extrahop/#/detections/detail/${id}`;

// ---------- TLS ----------
// Self-managed appliances often keep ExtraHop's self-signed certificate (CN unconfigured-device.example.net), which
// never matches the address. Instead of switching TLS checks off, Alkern NDR pins that one certificate: certs/extrahop.pem
// (EH_CA_FILE) is trusted as the root, and EH_TLS_FINGERPRINT replaces the host-name check. Any other certificate is
// refused before the API key is sent.
const normPin = s => String(s || '').toUpperCase().replace(/[^0-9A-F]/g, '').replace(/(..)(?!$)/g, '$1:');
const PIN = normPin(process.env.EH_TLS_FINGERPRINT);
const CA_FILE = path.resolve(__dirname, process.env.EH_CA_FILE || 'certs/extrahop.pem');
let tlsOpts = null;
function tlsOptions() {
  if (tlsOpts) return tlsOpts;
  tlsOpts = {};
  if (fs.existsSync(CA_FILE)) tlsOpts.ca = fs.readFileSync(CA_FILE);
  if (PIN) {
    tlsOpts.checkServerIdentity = (host, cert) => (cert.fingerprint256 === PIN ? undefined
      : Object.assign(new Error(`certificate ${cert.fingerprint256} does not match EH_TLS_FINGERPRINT`), { code: 'ERR_PIN_MISMATCH' }));
  }
  return tlsOpts;
}

// Minimal HTTPS client (Node's fetch cannot take per-request TLS options).
function httpsCall(url, { method = 'GET', headers = {}, body, timeout = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(url, { method, headers: { ...headers, ...(body && { 'Content-Length': Buffer.byteLength(body) }) }, ...tlsOptions() }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, ok: res.statusCode >= 200 && res.statusCode < 300, text: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', reject);
    });
    req.setTimeout(timeout, () => req.destroy(Object.assign(new Error('timed out'), { name: 'TimeoutError' })));
    req.on('error', reject);
    req.end(body);
  });
}
const tlsHint = e => {
  const code = String(e.code || e.cause?.code || '');
  if (code === 'ERR_PIN_MISMATCH') return `${e.message} (the appliance certificate changed: check it, then update EH_TLS_FINGERPRINT)`;
  if (/CERT|SELF_SIGNED|ALTNAME|UNABLE_TO_VERIFY/i.test(code)) return `TLS certificate not trusted (${code}): run "node tools/pin-cert.js" to pin the appliance certificate`;
  return e.name === 'TimeoutError' ? 'timed out' : code || e.message;
};

// ---------- HTTP ----------
// Only GETs, plus the POST searches that read data. Anything else (PATCH a detection, edit a watchlist, tag a device)
// is refused here, so Alkern NDR can never change the console even with a write-capable credential.
const READ_POSTS = new Set(['/detections/search', '/devices/search', '/records/search']);
function assertReadOnly(method, p) {
  if (method === 'GET' || (method === 'POST' && READ_POSTS.has(p))) return;
  throw Object.assign(new Error(`Blocked: Alkern NDR is read-only (${method} ${p})`), { status: 403 });
}

const token = { value: '', exp: 0, pending: null };
async function getToken(force = false) {
  if (!force && token.value && Date.now() < token.exp - 60000) return token.value;
  if (token.pending) return token.pending;
  token.pending = (async () => {
    let res;
    try {
      res = await httpsCall(`${EH.url}/oauth2/token`, {
        method: 'POST',
        headers: {
          Authorization: `Basic ${Buffer.from(`${EH.clientId}:${EH.clientSecret}`).toString('base64')}`,
          'Content-Type': 'application/x-www-form-urlencoded', 'Cache-Control': 'no-cache',
        },
        body: 'grant_type=client_credentials',
        timeout: 20000,
      });
    } catch (e) {
      throw Object.assign(new Error(`ExtraHop not reachable: ${tlsHint(e)}`), { status: 502 });
    }
    let body = {};
    try { body = JSON.parse(res.text); } catch { /* not JSON */ }
    if (!res.ok || !body.access_token) {
      throw Object.assign(new Error(`ExtraHop sign-in failed: HTTP ${res.status}${res.status === 400 || res.status === 401 ? ' (check EH_CLIENT_ID / EH_CLIENT_SECRET)' : ''}`), { status: 502 });
    }
    token.value = body.access_token;
    token.exp = Date.now() + (Number(body.expires_in) || 600) * 1000;
    return token.value;
  })().finally(() => { token.pending = null; });
  return token.pending;
}

async function call(method, p, body, retried = false) {
  assertReadOnly(method, p);
  if (demo.enabled) return demo.extrahop(method, p, body);
  const auth = mode() === 'apikey' ? `ExtraHop apikey=${EH.apiKey}` : `Bearer ${await getToken(retried)}`;
  let res;
  try {
    res = await httpsCall(`${EH.url}/api/v1${p}`, {
      method,
      headers: { Authorization: auth, Accept: 'application/json', ...(body && { 'Content-Type': 'application/json' }) },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch (e) {
    throw Object.assign(new Error(`ExtraHop not reachable: ${tlsHint(e)}`), { status: 502 });
  }
  if (res.status === 401 && mode() === 'oauth' && !retried) return call(method, p, body, true);
  const text = res.text;
  let data;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    const hint = res.status === 401 || res.status === 403 ? ' (check the API credential and its privileges)' : res.status === 404 ? ' (not found)' : '';
    const msg = typeof data === 'object' && data ? data.error_message || data.message || data.error || '' : '';
    throw Object.assign(new Error(`ExtraHop HTTP ${res.status}${hint}${msg ? `: ${String(msg).slice(0, 200)}` : ''}`), { status: res.status === 404 ? 404 : 502 });
  }
  return data;
}
const get = p => call('GET', p);
const post = (p, body) => call('POST', p, body);

// ---------- Small helpers ----------
const WIB = 7 * 3600 * 1000;
const dayKey = ms => new Date(ms + WIB).toISOString().slice(0, 10);
const cap = s => (s ? String(s)[0].toUpperCase() + String(s).slice(1).replace(/_/g, ' ') : '');
// Device roles come as snake_case ids ("nat_gateway", "vpn_client"): keep the acronyms upper case.
const ACRONYMS = /\b(pc|nat|vpn|dns|dhcp|db|http|https|voip|ldap|ntp|smtp|ssh|iot|nas|san|vm|ot|scada|plc|hmi)\b/gi;
const roleLabel = r => cap(r).replace(ACRONYMS, a => a.toUpperCase());
const iso = ms => (ms ? new Date(ms).toISOString() : '');
const bump = (m, k, n = 1) => k && m.set(k, (m.get(k) || 0) + n);
const topKeys = (m, n) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n).map(([k, c]) => ({ name: k, count: c }));
async function pool(items, n, fn) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
  }));
  return out;
}

// ---------- Detection vocabulary ----------
// Attack-chain categories RevealX puts on security detections; anything else (perf.*) is an operations detection.
const CATEGORY = {
  'sec.attack': 'Attack', 'sec.recon': 'Reconnaissance', 'sec.exploit': 'Exploitation', 'sec.lateral': 'Lateral movement',
  'sec.command': 'Command & control', 'sec.action': 'Actions on objective', 'sec.exfil': 'Exfiltration',
  'sec.caution': 'Caution', 'sec.hardening': 'Hardening', 'sec.botnet': 'Botnet', 'sec.ransomware': 'Ransomware', sec: 'Security',
};
// Order of the attack chain, for the dashboard and the report.
const CHAIN = ['sec.recon', 'sec.exploit', 'sec.lateral', 'sec.command', 'sec.action', 'sec.exfil'];
const categoryLabel = c => CATEGORY[c] || cap(String(c).replace(/^(sec|perf)\./, '')) || c;
const isSecurity = d => (d.categories || []).some(c => c === 'sec' || String(c).startsWith('sec.'));

// RevealX risk score bands (as in the console): 80+ high, 31-79 medium, 1-30 low.
const riskBand = s => (s == null ? 'None' : s >= 80 ? 'High' : s >= 31 ? 'Medium' : 'Low');
const STATUS = { new: 'New', in_progress: 'In progress', acknowledged: 'Acknowledged', closed: 'Closed' };
const statusLabel = s => STATUS[s] || (s ? cap(s) : 'Open');
const isOpen = d => d.status !== 'closed';

// Detection type names: GET /detections/formats (cached a day); the detection title is the fallback.
const formats = { at: 0, map: new Map() };
async function typeNames() {
  if (Date.now() - formats.at < 24 * 3600 * 1000) return formats.map;
  try {
    const list = await get('/detections/formats');
    formats.map = new Map((Array.isArray(list) ? list : []).map(f => [f.type, f.display_name || f.name || f.type]));
  } catch { /* older firmware: keep titles */ }
  formats.at = Date.now();
  return formats.map;
}

// ---------- Devices ----------
// Device records (participants) are cached 30 minutes; appliance UUIDs (for console links) an hour.
const DEVICE_TTL = 30 * 60 * 1000;
const devCache = new Map();
const nets = { at: 0, map: new Map() };
async function applianceUuids() {
  if (Date.now() - nets.at < 3600 * 1000) return nets.map;
  try {
    const list = await get('/networks');
    nets.map = new Map((Array.isArray(list) ? list : []).map(n => [String(n.node_id ?? null), n.appliance_uuid]));
  } catch { /* links fall back to the device search */ }
  nets.at = Date.now();
  return nets.map;
}

function deviceLink(d, uuids = nets.map) {
  const uuid = uuids.get(String(d.node_id ?? null)) || [...uuids.values()][0];
  return uuid && d.discovery_id ? `${uiBase()}/extrahop/#/metrics/devices/${uuid}.${d.discovery_id}/overview/` : `${uiBase()}/extrahop/#/Devices`;
}

const none = v => (v == null || v === '' || v === 'None' ? '' : v);
function deviceSummary(d, uuids) {
  if (!d) return null;
  return {
    id: d.id, name: none(d.display_name) || none(d.custom_name) || none(d.default_name) || none(d.ipaddr4) || `Device ${d.id}`,
    ip: none(d.ipaddr4) || none(d.ipaddr6), ip6: none(d.ipaddr6), mac: none(d.macaddr), vendor: none(d.vendor),
    role: roleLabel(none(d.role)), roleId: none(d.role), model: none(d.custom_model) || none(d.model), deviceClass: none(d.device_class),
    dns: none(d.dns_name), dhcp: none(d.dhcp_name), netbios: none(d.netbios_name), cdp: none(d.cdp_name),
    vlan: d.vlanid ?? '', analysis: cap(none(d.analysis)), critical: Boolean(d.critical || d.custom_criticality === 'critical'),
    watchlist: Boolean(d.on_watchlist), l3: Boolean(d.is_l3),
    cloud: none(d.cloud_instance_name) || none(d.cloud_instance_id), vpc: none(d.vpc_id), subnet: none(d.subnet_id),
    // last_seen_time is often empty; the record's last change is the closest stand-in.
    discovered: iso(d.discover_time), lastSeen: iso(d.last_seen_time || d.mod_time), description: none(d.description),
    link: deviceLink(d, uuids),
  };
}

async function device(id, fresh = false) {
  const hit = devCache.get(id);
  if (!fresh && hit && Date.now() - hit.at < DEVICE_TTL) return hit.d;
  let d = null;
  try { d = await get(`/devices/${id}`); } catch (e) { if (e.status !== 404) throw e; }
  devCache.set(id, { at: Date.now(), d });
  return d;
}

// ---------- Detections ----------
// Devices are keyed by id; IP participants by address (RevealX gives the same IP a new object_id per entry).
const pkey = p => (p.object_type === 'device' ? `d:${p.object_id}` : `i:${p.object_value}`);
const isDevice = (p, id) => p.object_type === 'device' && p.object_id === id;

function participantSummary(p, devices = new Map()) {
  const isDev = p.object_type === 'device';
  const d = isDev ? devices.get(p.object_id) : null;
  return {
    role: p.role || 'participant', kind: isDev ? 'device' : 'ipaddr', deviceId: isDev ? p.object_id : null,
    name: d?.name || p.hostname || (isDev ? `Device ${p.object_id}` : p.object_value) || '',
    ip: d?.ip || (isDev ? '' : p.object_value || ''), mac: d?.mac || '', vendor: d?.vendor || '', deviceRole: d?.role || '',
    hostname: p.hostname || '', external: Boolean(p.external), critical: Boolean(d?.critical), link: d?.link || '',
    scanner: p.scanner_service || '', endpoint: p.endpoint || '', username: p.username || '',
  };
}

// Detection descriptions are Markdown with console-relative links ("#/metrics/devices/..."): make them absolute.
const fixLinks = md => String(md || '').replace(/\]\((#\/[^)]+)\)/g, (_, h) => `](${uiBase()}/extrahop/${h})`)
  .replace(/\]\(\/extrahop\/(#[^)]+)\)/g, (_, h) => `](${uiBase()}/extrahop/${h})`);

function detectionSummary(d, devices, names = formats.map) {
  // RevealX can list the same participant twice (one entry per endpoint): keep one per role and object.
  const seen = new Set();
  const parts = (d.participants || []).filter(p => {
    const k = `${p.role}|${pkey(p)}`;
    return !seen.has(k) && seen.add(k);
  }).map(p => participantSummary(p, devices));
  return {
    id: d.id, title: d.title || names.get(d.type) || cap(d.type), type: d.type, typeName: names.get(d.type) || d.title || cap(d.type),
    risk: d.risk_score ?? null, band: riskBand(d.risk_score), categories: d.categories || [],
    // Every security detection carries "sec" (and most "sec.attack"): show the specific stages when there are any.
    categoryLabels: (d.categories || []).filter(c => !['sec', 'sec.attack'].includes(c) || d.categories.every(x => ['sec', 'sec.attack'].includes(x)) && c !== 'sec').map(categoryLabel),
    security: isSecurity(d), status: d.status || null, statusLabel: statusLabel(d.status), open: isOpen(d),
    resolution: d.resolution || '', assignee: d.assignee || '', ticketId: d.ticket_id || '',
    // Newer firmware has no end_time: the last update is when the activity was last seen.
    start: iso(d.start_time), end: iso(d.end_time || d.update_time), updated: iso(d.update_time || d.mod_time),
    tactics: (d.mitre_tactics || []).map(t => ({ id: t.id, name: t.name })),
    techniques: (d.mitre_techniques || []).map(t => ({ id: t.id, name: t.name })),
    offenders: parts.filter(p => p.role === 'offender'), victims: parts.filter(p => p.role === 'victim'),
    participants: parts, userCreated: Boolean(d.is_user_created), recommended: Boolean(d.recommended),
    tunedBy: tuning.match(d)?.id || '',
    link: d.url || detectionLink(d.id),
  };
}

// The detections of the last N days, cached 5 minutes. The API pages 200 at a time; capped so a noisy
// network cannot stall the app (the cap is shown in the UI).
const SET_MAX = 4000;
const SET_TTL = 5 * 60 * 1000;
const setCache = new Map();
async function detectionSet(days, fresh = false) {
  const key = String(days);
  const hit = setCache.get(key);
  if (!fresh && hit && Date.now() - hit.at < SET_TTL) return hit;
  if (hit?.pending) return hit.pending;
  const pending = (async () => {
    const from = Date.now() - days * 86400000;
    const all = [];
    for (let offset = 0; offset < SET_MAX; offset += 200) {
      const page = await post('/detections/search', { from, limit: 200, offset, sort: [{ field: 'mod_time', direction: 'desc' }] });
      const list = Array.isArray(page) ? page : [];
      all.push(...list);
      if (list.length < 200) break;
    }
    all.sort((a, b) => (b.start_time || 0) - (a.start_time || 0));
    const entry = { at: Date.now(), cachedAt: new Date().toISOString(), list: all, capped: all.length >= SET_MAX };
    setCache.set(key, entry);
    return entry;
  })();
  setCache.set(key, { ...(hit || {}), pending });
  try { return await pending; } catch (e) { if (hit?.list) setCache.set(key, hit); else setCache.delete(key); throw e; }
}

// Resolves the device participants of these detections (cached), returns id -> summary.
async function resolveDevices(dets) {
  const ids = [...new Set(dets.flatMap(d => (d.participants || []).filter(p => p.object_type === 'device' && p.object_id).map(p => p.object_id)))];
  const uuids = await applianceUuids();
  const out = new Map();
  await pool(ids, 8, async id => { out.set(id, deviceSummary(await device(id).catch(() => null), uuids)); });
  return out;
}

const DAYS = [1, 7, 14, 30, 90];
const pickDays = (q, def = 7) => { const n = Number(q.get('days')); return DAYS.includes(n) ? n : def; };

function filterDetections(list, q) {
  const scope = q.get('scope') || 'security';
  const status = q.get('status') || '';
  const minRisk = Number(q.get('risk')) || 0;
  const cat = q.get('category') || '';
  const tactic = q.get('tactic') || '';
  const type = q.get('type') || '';
  const device = Number(q.get('device')) || 0;
  // Tuned detections (known noise) are hidden unless asked for: tuned=all shows them too, tuned=only just them.
  const tuned = q.get('tuned') || '';
  return list.filter(d => (tuned === 'all' || (tuned === 'only') === Boolean(tuning.match(d))) && (scope === 'all' || (scope === 'security' ? isSecurity(d) : !isSecurity(d))) &&
    (!status || (status === 'open' ? isOpen(d) : (d.status || 'new') === status)) &&
    (!minRisk || (d.risk_score || 0) >= minRisk) &&
    (!cat || (d.categories || []).includes(cat)) &&
    (!tactic || (d.mitre_tactics || []).some(t => t.id === tactic)) &&
    (!type || d.type === type) &&
    (!device || (d.participants || []).some(p => isDevice(p, device))));
}

// Text search runs after device names are known, so "WIN-GN528" finds detections by hostname too.
const matches = (s, term) => [s.title, s.typeName, s.type, String(s.id), s.ticketId, s.assignee,
  ...s.participants.flatMap(p => [p.name, p.ip, p.hostname, p.mac])].some(x => String(x || '').toLowerCase().includes(term));

const PAGE = 50;
async function detections(q) {
  const days = pickDays(q, 7);
  const set = await detectionSet(days, q.get('fresh') === '1');
  let list = filterDetections(set.list, q);
  const term = (q.get('q') || '').trim().toLowerCase();
  const names = await typeNames();
  if (term) {
    const devs = await resolveDevices(list.slice(0, 1500));
    list = list.filter(d => matches(detectionSummary(d, devs, names), term));
  }
  const offset = Math.max(0, Number(q.get('offset')) || 0);
  const page = list.slice(offset, offset + PAGE);
  const devs = await resolveDevices(page);
  return {
    total: list.length, offset, days, capped: set.capped, cachedAt: set.cachedAt,
    items: page.map(d => detectionSummary(d, devs, names)),
    console: uiBase(),
  };
}

// Public IPs and domains a detection names: external participants and values in its properties.
function detectionIocs(d, s) {
  const out = new Set();
  const add = v => {
    const x = String(v || '').trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/:\d+$/, '');
    const t = intel.classify(x);
    if (t && !intel.isPrivate(t, x)) out.add(x);
  };
  s.participants.forEach(p => { if (p.kind === 'ipaddr' || p.external) { add(p.ip); add(p.hostname); } });
  const walk = (v, depth = 0) => {
    if (depth > 4 || out.size > 40) return;
    if (Array.isArray(v)) v.forEach(x => walk(x, depth + 1));
    else if (v && typeof v === 'object') Object.values(v).forEach(x => walk(x, depth + 1));
    else if (typeof v === 'string' && v.length < 300) v.split(/[\s,;]+/).forEach(add);
  };
  walk(d.properties);
  return [...out].slice(0, 20);
}

async function detection(id) {
  const raw = await get(`/detections/${id}`);
  const names = await typeNames();
  const devs = await resolveDevices([raw]);
  const s = detectionSummary(raw, devs, names);
  // Related: other detections of the last 30 days that share a device or IP with this one.
  let related = [];
  try {
    const set = await detectionSet(30);
    const keys = new Set((raw.participants || []).map(pkey));
    const rel = set.list.filter(d => d.id !== raw.id && (d.participants || []).some(p => keys.has(pkey(p)))).slice(0, 25);
    const rdevs = await resolveDevices(rel);
    related = rel.map(d => detectionSummary(d, rdevs, names));
  } catch { /* related list is optional */ }
  return {
    ...s, description: fixLinks(raw.description), properties: raw.properties || {},
    devices: [...devs.values()].filter(Boolean), iocs: detectionIocs(raw, s), related,
  };
}

// ---------- Dashboard ----------
function buildDashboard(list, days, devs = new Map(), names = new Map(), now = Date.now()) {
  const sec = list.filter(isSecurity);
  const byDay = new Map();
  const cats = new Map(), tactics = new Map(), types = new Map(), bands = new Map(), statuses = new Map();
  const victims = new Map(), offenders = new Map();
  for (const d of sec) {
    bump(byDay, dayKey(d.start_time || now));
    (d.categories || []).filter(c => CHAIN.includes(c)).forEach(c => bump(cats, c));
    (d.mitre_tactics || []).forEach(t => bump(tactics, `${t.id}|${t.name}`));
    bump(types, d.type);
    bump(bands, riskBand(d.risk_score));
    bump(statuses, statusLabel(d.status));
    for (const p of d.participants || []) {
      const k = pkey(p);
      bump(p.role === 'victim' ? victims : p.role === 'offender' ? offenders : new Map(), k);
    }
  }
  const trend = [];
  for (let i = days - 1; i >= 0; i--) {
    const day = dayKey(now - i * 86400000);
    trend.push({ day, count: byDay.get(day) || 0 });
  }
  const label = k => {
    if (k.startsWith('i:')) return { name: k.slice(2), ip: k.slice(2), external: true };
    const d = devs.get(Number(k.slice(2)));
    return { name: d?.name || `Device ${k.slice(2)}`, ip: d?.ip || '', id: Number(k.slice(2)), critical: Boolean(d?.critical) };
  };
  const ents = (m, n) => topKeys(m, n).map(e => ({ ...label(e.name), count: e.count }));
  return {
    days,
    total: sec.length,
    open: sec.filter(isOpen).length,
    high: sec.filter(d => (d.risk_score || 0) >= 80).length,
    highOpen: sec.filter(d => (d.risk_score || 0) >= 80 && isOpen(d)).length,
    victims: victims.size, offenders: offenders.size,
    external: [...offenders.keys()].filter(k => k.startsWith('i:')).length,
    ops: list.length - sec.length,
    trend,
    chain: CHAIN.map(c => ({ id: c, name: categoryLabel(c), count: cats.get(c) || 0 })),
    tactics: topKeys(tactics, 8).map(t => { const [id, name] = t.name.split('|'); return { id, name: `${name} (${id})`, count: t.count }; }),
    types: topKeys(types, 10).map(t => ({ id: t.name, name: names.get(t.name) || cap(t.name), count: t.count })),
    bands: ['High', 'Medium', 'Low'].map(b => ({ name: b, count: bands.get(b) || 0 })),
    statuses: topKeys(statuses, 6),
    topVictims: ents(victims, 10), topOffenders: ents(offenders, 10),
    recent: sec.filter(d => (d.risk_score || 0) >= 80 && isOpen(d)).slice(0, 8),
  };
}

async function dashboard(q) {
  const days = pickDays(q, 7);
  const set = await detectionSet(days, q.get('fresh') === '1');
  const names = await typeNames();
  // Tuned detections (known noise) stay out of every number on the dashboard.
  const list = set.list.filter(d => !tuning.match(d));
  const sec = list.filter(isSecurity);
  const tunedOut = set.list.filter(isSecurity).length - sec.length;
  // Resolve only the devices the dashboard names (top victims / offenders and the recent high-risk list).
  const pre = buildDashboard(list, days, new Map(), names);
  const ids = [...pre.topVictims, ...pre.topOffenders].filter(e => e.id).map(e => ({ participants: [{ object_type: 'device', object_id: e.id }] }));
  const devs = await resolveDevices([...ids, ...pre.recent]);
  const d = buildDashboard(list, days, devs, names);
  return { ...d, tunedOut, recent: d.recent.map(x => detectionSummary(x, devs, names)), capped: set.capped, cachedAt: set.cachedAt, console: uiBase(), securityTotal: sec.length };
}

// ---------- Devices page ----------
const reEsc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// The ipaddr field only takes "=" (an address or CIDR): "10.9" becomes 10.9.0.0/16, "10.9.4" 10.9.4.0/24.
function ipOperand(term) {
  if (intel.classify(term) === 'ip' || /^[\d.]+\/\d{1,2}$|^[0-9a-f:]+\/\d{1,3}$/i.test(term)) return term;
  const parts = term.replace(/\.$/, '').split('.');
  if (!/^\d{1,3}(\.\d{1,3}){0,2}\.?$/.test(term) || parts.some(p => Number(p) > 255)) return '';
  return `${[...parts, '0', '0', '0'].slice(0, 4).join('.')}/${parts.length * 8}`;
}

// Security detection counts per device over the cached 30-day set (no extra API calls when it is warm).
async function deviceCounts() {
  const counts = new Map();
  const high = new Map();
  try {
    const set = await detectionSet(30);
    for (const d of set.list.filter(d => isSecurity(d) && !tuning.match(d))) {
      for (const p of d.participants || []) {
        if (p.object_type !== 'device') continue;
        bump(counts, p.object_id);
        if ((d.risk_score || 0) >= 80) bump(high, p.object_id);
      }
    }
  } catch { /* counts are optional */ }
  return { counts, high };
}

const DEV_PAGE = 100;
async function devices(q) {
  const days = pickDays(q, 7);
  const term = (q.get('q') || '').trim();
  const role = (q.get('role') || '').trim();
  const offset = Math.max(0, Number(q.get('offset')) || 0);
  const uuids = await applianceUuids();
  const { counts, high } = await deviceCounts();
  const withCounts = d => ({ ...deviceSummary(d, uuids), detections: counts.get(d.id) || 0, highRisk: high.get(d.id) || 0 });

  // "With detections": the devices in detections of the last 30 days, most detections first (search / role filtered here).
  if (q.get('risky') === '1') {
    const ids = [...counts.entries()].sort((a, b) => (high.get(b[0]) || 0) - (high.get(a[0]) || 0) || b[1] - a[1]).map(([id]) => id);
    const low = term.toLowerCase();
    const out = [];
    for (let i = 0; i < ids.length && out.length <= offset + DEV_PAGE; i += 25) {
      const batch = await pool(ids.slice(i, i + 25), 8, async id => withCounts(await device(id).catch(() => null)));
      out.push(...batch.filter(d => d.id != null && (!role || d.roleId === role) &&
        (!low || [d.name, d.ip, d.mac, d.dns].some(x => String(x || '').toLowerCase().includes(low)))));
    }
    return { items: out.slice(offset, offset + DEV_PAGE), offset, more: out.length > offset + DEV_PAGE, days: 30, risky: true };
  }

  const rules = [];
  if (term) {
    const any = [{ field: 'name', operator: '~', operand: reEsc(term) }];
    if (/^[0-9a-f]{2}([:-][0-9a-f]{0,2})+$/i.test(term)) any.push({ field: 'macaddr', operator: '~', operand: reEsc(term.replace(/-/g, ':')) });
    const ip = ipOperand(term);
    if (ip) any.unshift({ field: 'ipaddr', operator: '=', operand: ip });
    rules.push(any.length === 1 ? any[0] : { operator: 'or', rules: any });
  }
  if (role) rules.push({ field: 'role', operator: '=', operand: role });
  if (q.get('l3') !== '0') rules.push({ field: 'ipaddr', operator: 'exists' });
  const body = { active_from: Date.now() - days * 86400000, limit: DEV_PAGE, offset };
  if (rules.length) body.filter = rules.length === 1 ? rules[0] : { operator: 'and', rules };
  const list = await post('/devices/search', body);
  const items = (Array.isArray(list) ? list : []).map(d => {
    devCache.set(d.id, { at: Date.now(), d });
    return withCounts(d);
  });
  return { items, offset, more: items.length === DEV_PAGE, days };
}

async function deviceDetail(id) {
  const raw = await device(id, true);
  if (!raw) throw Object.assign(new Error('Device not found'), { status: 404 });
  const uuids = await applianceUuids();
  const s = deviceSummary(raw, uuids);
  let dets = [];
  try {
    const set = await detectionSet(30);
    const mine = set.list.filter(d => (d.participants || []).some(p => isDevice(p, id))).slice(0, 50);
    const devs = await resolveDevices(mine);
    const names = await typeNames();
    dets = mine.map(d => ({ ...detectionSummary(d, devs, names), as: (d.participants || []).find(p => isDevice(p, id))?.role || '' }));
  } catch { /* detections are optional */ }
  return { ...s, detections: dets };
}

// ---------- Global search ----------
async function search(q) {
  const term = (q.get('q') || '').trim();
  if (term.length < 2) return { term, devices: [], detections: [] };
  const [devs, dets] = await Promise.all([
    devices(new URLSearchParams({ q: term, days: '30' })).then(r => r.items).catch(() => []),
    detections(new URLSearchParams({ q: term, days: '30', scope: 'all' })).catch(() => ({ items: [], total: 0 })),
  ]);
  return { term, devices: devs.slice(0, 6), deviceMore: devs.length > 6, detections: dets.items.slice(0, 6), detectionTotal: dets.total };
}

/** Every L3 device active in the period (Sync page), 500 per page, 10,000 at most; cached 30 minutes. */
const invCache = new Map();
async function inventory(days, fresh = false) {
  days = DAYS.includes(days) ? days : 7;
  const hit = invCache.get(days);
  if (!fresh && hit && Date.now() - hit.at < DEVICE_TTL) return hit.v;
  const uuids = await applianceUuids();
  const out = [];
  let capped = false;
  for (let offset = 0; ; offset += 500) {
    if (offset >= 10000) { capped = true; break; }
    const list = await post('/devices/search', { active_from: Date.now() - days * 86400000, limit: 500, offset, filter: { field: 'ipaddr', operator: 'exists' } });
    const page = Array.isArray(list) ? list : [];
    for (const d of page) { devCache.set(d.id, { at: Date.now(), d }); out.push(deviceSummary(d, uuids)); }
    if (page.length < 500) break;
  }
  const v = { days, capped, devices: out, at: new Date().toISOString() };
  invCache.set(days, { at: Date.now(), v });
  return v;
}

async function about() {
  const info = await get('/extrahop');
  return { version: info?.version || '', platform: info?.platform || '', hostname: info?.display_host || info?.hostname || '' };
}

module.exports = {
  EH, mode, configured, uiBase, assertReadOnly, detectionSummary, participantSummary, deviceSummary, buildDashboard,
  filterDetections, detectionIocs, fixLinks, roleLabel, ipOperand, riskBand, isSecurity, categoryLabel, statusLabel, CHAIN, dayKey,
  detections, detection, dashboard, devices, deviceDetail, search, about, inventory,
};
