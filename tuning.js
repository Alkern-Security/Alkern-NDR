'use strict';
// Local tuning rules: detections an analyst has judged as known noise (a scanner, a backup job, an approved tool).
// A tuned detection drops out of the dashboard, the device counts and the default Detections list; it is never deleted
// and RevealX is never changed (the Tuning page gives the matching RevealX steps to apply in the console).
// Rules live in data/tuning.json (git-ignored: they name internal devices and IPs).

const fs = require('fs');
const path = require('path');

const FILE = process.env.NDR_TUNING_FILE || path.join(__dirname, 'data', 'tuning.json');
const MAX_RULES = 500;
const EXPIRY_DAYS = [0, 7, 30, 90, 180, 365]; // 0 = never
let rules = null;

function load() {
  if (rules) return rules;
  try { rules = JSON.parse(fs.readFileSync(FILE, 'utf8')).rules || []; } catch { rules = []; }
  return rules;
}

function save() {
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  const tmp = `${FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ rules }, null, 2));
  fs.renameSync(tmp, FILE);
}

const active = (r, now = Date.now()) => !r.expires || Date.parse(r.expires) > now;

// A participant in a rule: a device (by id) or an IP address participant (by address, as pkey in extrahop.js).
const partMatch = (p, want) => (want.kind === 'device'
  ? p.object_type === 'device' && p.object_id === want.id
  : p.object_type !== 'device' && String(p.object_value || '').toLowerCase() === want.value);
const roleMatch = (d, role, want) => !want || (d.participants || []).some(p => p.role === role && partMatch(p, want));

function matches(r, d) {
  return (!r.type || d.type === r.type) && roleMatch(d, 'offender', r.offender) && roleMatch(d, 'victim', r.victim);
}

// The first active rule that tunes this raw RevealX detection, or null.
function match(d, list = load(), now = Date.now()) {
  return list.find(r => active(r, now) && matches(r, d)) || null;
}

const clip = (v, n) => String(v ?? '').trim().slice(0, n);
function cleanPart(p) {
  if (!p) return null;
  const label = clip(p.label, 120);
  if (p.kind === 'device' && Number.isSafeInteger(Number(p.id)) && Number(p.id) > 0) return { kind: 'device', id: Number(p.id), label };
  const v = String(p.value || '').trim().toLowerCase();
  if (p.kind === 'ip' && /^[0-9a-f:.]{2,45}$/.test(v) && /[.:]/.test(v)) return { kind: 'ip', value: v, label };
  throw Object.assign(new Error('Invalid participant: a device id or an IP address'), { status: 400 });
}

function create(input, now = Date.now()) {
  const list = load();
  if (list.length >= MAX_RULES) throw Object.assign(new Error(`At most ${MAX_RULES} tuning rules`), { status: 400 });
  const type = clip(input.type, 100);
  if (type && !/^[a-z0-9_.-]+$/i.test(type)) throw Object.assign(new Error('Invalid detection type'), { status: 400 });
  const offender = cleanPart(input.offender);
  const victim = cleanPart(input.victim);
  // A rule must name at least one participant: tuning a whole detection type network-wide hides too much.
  if (!offender && !victim) throw Object.assign(new Error('Pick an offender or a victim: a rule cannot cover every device'), { status: 400 });
  const reason = clip(input.reason, 300);
  if (!reason) throw Object.assign(new Error('Give a reason (why this is not a threat)'), { status: 400 });
  const days = Number(input.expiresDays ?? 90);
  if (!EXPIRY_DAYS.includes(days)) throw Object.assign(new Error('Invalid expiry'), { status: 400 });
  let id = `T${now.toString(36).toUpperCase()}`;
  while (list.some(r => r.id === id)) id += 'X';
  const rule = {
    id, type, typeName: clip(input.typeName, 120), offender, victim, reason,
    author: clip(input.author, 60), created: new Date(now).toISOString(),
    expires: days ? new Date(now + days * 86400000).toISOString() : null,
  };
  list.push(rule);
  save();
  return rule;
}

function remove(id) {
  const list = load();
  const i = list.findIndex(r => r.id === id);
  if (i < 0) throw Object.assign(new Error('Rule not found'), { status: 404 });
  list.splice(i, 1);
  save();
}

// Tests swap the rule list without touching the file.
const _set = list => { rules = list; };

module.exports = { load, match, matches, active, create, remove, EXPIRY_DAYS, _set };
