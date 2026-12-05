'use strict';
// SentinelOne, read-only, for the Sync page: the agent list, nothing else.
// S1_URL / S1_TOKEN from .env (copied in server.js to NDR_S1_URL / NDR_S1_TOKEN). Only GET on the paths below; the token never reaches the browser.

const demo = require('./demo.js');

const ALLOW = new Set(['agents']);
const base = () => String(process.env.NDR_S1_URL || '').replace(/\/+$/, '');
const token = () => process.env.NDR_S1_TOKEN || '';
// Only SentinelOne cloud consoles (https://<name>.sentinelone.net).
const configured = () => demo.enabled || Boolean(token() && /^https:\/\/[a-z0-9-]+\.sentinelone\.net$/i.test(base()));

async function rest(p, query = {}) {
  if (!ALLOW.has(p)) throw Object.assign(new Error(`Blocked: Alkern NDR reads only ${[...ALLOW].join(', ')} from SentinelOne`), { status: 403 });
  if (demo.enabled) return demo.s1(p, query);
  if (!configured()) throw Object.assign(new Error('SentinelOne is not set up: set S1_URL and S1_TOKEN in .env'), { status: 503 });
  const qs = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== undefined && v !== '')).toString();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 60000);
  try {
    const res = await fetch(`${base()}/web/api/v2.1/${p}${qs ? `?${qs}` : ''}`, {
      method: 'GET', signal: ctrl.signal, headers: { Authorization: `ApiToken ${token()}`, Accept: 'application/json' },
    }).catch(e => { throw Object.assign(new Error(e.name === 'AbortError' ? 'SentinelOne did not answer within 60 s' : `SentinelOne unreachable (${e.cause?.code || e.message})`), { status: 502 }); });
    const text = await res.text();
    let j; try { j = JSON.parse(text); } catch { j = {}; }
    if (!res.ok) throw Object.assign(new Error(j?.errors?.[0]?.detail || j?.errors?.[0]?.title || `SentinelOne HTTP ${res.status}`), { status: res.status });
    return j;
  } finally { clearTimeout(timer); }
}

module.exports = { configured, rest, ALLOW };
