'use strict';
// Threat intel enrichment (same sources and verdict rules as Alkern-EDR): hashes, public IPs and domains only.
// API keys come from process.env (server.js loads .env first) and never reach the browser.

const fs = require('fs');
const path = require('path');
const net = require('net');
const demo = require('./demo.js');

const KEYS = {
  virustotal: process.env.VT_API_KEY,
  otx: process.env.OTX_API_KEY,
  abusech: process.env.ABUSECH_AUTH_KEY,
  abuseipdb: process.env.ABUSEIPDB_API_KEY,
  hybrid: process.env.HYBRID_ANALYSIS_API_KEY,
};
// Sources with key: null are free and need no API key.
const hasKey = s => demo.enabled || !s.key || Boolean(KEYS[s.key]);
const ENV_NAME = {
  virustotal: 'VT_API_KEY', otx: 'OTX_API_KEY', abusech: 'ABUSECH_AUTH_KEY',
  abuseipdb: 'ABUSEIPDB_API_KEY', hybrid: 'HYBRID_ANALYSIS_API_KEY',
};

// ---------- IOC classification ----------
function classify(v) {
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'sha1';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
  if (net.isIP(v)) return 'ip';
  if (/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v)) return 'domain';
  return null;
}
const isHash = t => t === 'sha256' || t === 'sha1' || t === 'md5';

function isPrivate(type, v) {
  if (type === 'ip') {
    if (net.isIPv4(v)) {
      const [a, b] = v.split('.').map(Number);
      return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
    }
    return /^(::1$|fe[89ab]|f[cd])/i.test(v);
  }
  if (type === 'domain') {
    const blocked = ['local', 'lan', 'internal', 'corp', 'home.arpa', 'localdomain',
      ...(process.env.INTERNAL_DOMAINS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)];
    return blocked.some(d => v === d || v.endsWith('.' + d));
  }
  return false;
}

// ---------- HTTP helpers ----------
async function request(url, opts = {}) {
  const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(15000) });
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = text; }
  return { status: res.status, body };
}

const fail = (status, body) => ({
  status: 'error',
  summary: `HTTP ${status}${status === 401 || status === 403 ? ' (check API key)' : status === 429 ? ' (rate limited)' : ''}`,
  details: typeof body === 'object' && body ? [['Response', JSON.stringify(body).slice(0, 200)]] : [],
});
const date = v => (typeof v === 'number' ? new Date(v * 1000).toISOString().slice(0, 10) : v ? String(v).slice(0, 10) : '');
const uniq = arr => [...new Set(arr.filter(Boolean))];

// ---------- VirusTotal rate limiting ----------
// Free tier: 4 requests/minute, 500/day (override with VT_RATE_PER_MIN / VT_DAILY_LIMIT for a paid key).
// Requests over the per-minute limit wait their turn in a queue instead of failing.
const VT_PER_MIN = Math.max(1, Number(process.env.VT_RATE_PER_MIN) || 4);
const VT_PER_DAY = Math.max(1, Number(process.env.VT_DAILY_LIMIT) || 500);
const vt = { calls: [], queued: 0, chain: Promise.resolve(), day: '', used: 0 };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const utcDay = () => new Date().toISOString().slice(0, 10);

function vtTake() {
  vt.queued++;
  const turn = vt.chain.then(async () => {
    for (;;) {
      const now = Date.now();
      while (vt.calls.length && now - vt.calls[0] >= 60000) vt.calls.shift();
      if (vt.calls.length < VT_PER_MIN) { vt.calls.push(now); return; }
      await sleep(60000 - (now - vt.calls[0]) + 100);
    }
  }).finally(() => { vt.queued--; });
  vt.chain = turn.catch(() => {});
  return turn;
}

function vtUsedToday() {
  if (vt.day !== utcDay()) { vt.day = utcDay(); vt.used = 0; }
  return vt.used;
}
function vtCount() {
  vtUsedToday();
  vt.used++;
  saveCacheSoon();
}
function vtInfo() {
  const now = Date.now();
  const recent = vt.calls.filter(t => now - t < 60000);
  const backlog = Math.max(0, vt.queued - (VT_PER_MIN - recent.length));
  // The next slot frees when the oldest call in the window turns 60 s old; each further full batch adds a minute.
  const firstFree = recent.length ? Math.max(0, 60000 - (now - recent[0])) : 0;
  return {
    perMinute: VT_PER_MIN, dailyLimit: VT_PER_DAY, usedToday: vtUsedToday(), queued: vt.queued,
    waitSeconds: backlog ? Math.ceil(firstFree / 1000) + (Math.ceil(backlog / VT_PER_MIN) - 1) * 60 : 0,
  };
}

// ---------- Sources ----------
const SOURCES = {
  virustotal: {
    name: 'VirusTotal', key: 'virustotal', types: ['sha256', 'sha1', 'md5', 'ip', 'domain'],
    async lookup(type, v) {
      const [api, gui] = type === 'ip' ? ['ip_addresses', 'ip-address'] : type === 'domain' ? ['domains', 'domain'] : ['files', 'file'];
      const link = `https://www.virustotal.com/gui/${gui}/${encodeURIComponent(v)}`;
      const quotaMsg = { status: 'error', summary: `Daily VirusTotal quota (${VT_PER_DAY}) used up; it resets at 00:00 UTC (07:00 WIB)`, link };
      if (vtUsedToday() >= VT_PER_DAY) return quotaMsg;
      const call = async () => {
        await vtTake();
        vtCount();
        return request(`https://www.virustotal.com/api/v3/${api}/${encodeURIComponent(v)}`, { headers: { 'x-apikey': KEYS.virustotal } });
      };
      let r = await call();
      if (r.status === 429) {
        if (r.body?.error?.code === 'QuotaExceededError') { vt.used = VT_PER_DAY; saveCacheSoon(); return quotaMsg; }
        await sleep(60000); // rate limited by VirusTotal itself (e.g. key shared with other tools): retry once
        r = await call();
      }
      if (r.status === 404) return { status: 'not_found', summary: 'Not found on VirusTotal', link };
      if (r.status !== 200) return { ...fail(r.status, r.body), link };
      const a = r.body.data.attributes;
      const s = a.last_analysis_stats || {};
      // Same denominator as the VirusTotal website: engines that returned a result
      // (excludes type-unsupported, timeout and failure).
      const total = (s.malicious || 0) + (s.suspicious || 0) + (s.undetected || 0) + (s.harmless || 0);
      const mal = s.malicious || 0;
      const sus = s.suspicious || 0;
      const family = a.popular_threat_classification?.suggested_threat_label || '';
      const details = [['Detections', `${mal}/${total} malicious${sus ? `, ${sus} suspicious` : ''}`]];
      if (family) details.push(['Threat label', family]);
      if (isHash(type)) {
        if (a.meaningful_name) details.push(['Known name', a.meaningful_name]);
        if (a.type_description) details.push(['File type', a.type_description]);
        if (a.first_submission_date) details.push(['First seen', date(a.first_submission_date)]);
        const sig = a.signature_info;
        details.push(['Signature', sig ? [sig.verified, sig.signers].filter(Boolean).join(' | ') || 'present' : 'none']);
      } else {
        if (a.country) details.push(['Country', a.country]);
        if (a.as_owner) details.push(['AS owner', a.as_owner]);
        if (a.registrar) details.push(['Registrar', a.registrar]);
        if (a.categories) details.push(['Categories', uniq(Object.values(a.categories)).join(', ')]);
      }
      if (a.tags?.length) details.push(['Tags', a.tags.slice(0, 8).join(', ')]);
      const detectedAs = uniq(Object.values(a.last_analysis_results || {})
        .filter(x => x.category === 'malicious' && x.result).map(x => x.result));
      return {
        status: mal >= 5 ? 'malicious' : mal + sus > 0 ? 'suspicious' : 'clean',
        summary: `${mal}/${total} engines flag as malicious`, family, details, link,
        meta: {
          malicious: mal, suspicious: sus, total, label: family, detectedAs: detectedAs.slice(0, 5),
          families: uniq((a.popular_threat_classification?.popular_threat_name || []).map(x => x.value)),
          categories: uniq((a.popular_threat_classification?.popular_threat_category || []).map(x => x.value)),
          tags: a.tags || [],
          md5: a.md5, sha1: a.sha1, sha256: a.sha256, size: a.size, fileType: a.type_description,
          name: a.meaningful_name, names: (a.names || []).slice(0, 10),
          firstSeen: date(a.first_submission_date), lastSeen: date(a.last_analysis_date),
          signed: a.signature_info ? Boolean(a.signature_info.signers || a.signature_info.verified) : undefined,
          signers: a.signature_info?.signers, product: a.signature_info?.product,
          country: a.country, asOwner: a.as_owner, asn: a.asn, network: a.network,
          registrar: a.registrar, created: date(a.creation_date),
          domainCategories: a.categories ? uniq(Object.values(a.categories)) : undefined,
        },
      };
    },
  },

  malwarebazaar: {
    name: 'MalwareBazaar', key: 'abusech', types: ['sha256', 'sha1', 'md5'],
    async lookup(type, v) {
      const link = `https://bazaar.abuse.ch/browse.php?search=${type}%3A${v}`;
      const r = await request('https://mb-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { 'Auth-Key': KEYS.abusech }, body: new URLSearchParams({ query: 'get_info', hash: v }),
      });
      if (r.status !== 200) return { ...fail(r.status, r.body), link };
      if (r.body.query_status !== 'ok') {
        return /not_found|no_results/.test(r.body.query_status)
          ? { status: 'not_found', summary: 'Not a known malware sample', link }
          : { status: 'error', summary: String(r.body.query_status), link };
      }
      const d = r.body.data[0];
      return {
        status: 'malicious', summary: `Known malware sample${d.signature ? ': ' + d.signature : ''}`, family: d.signature || '',
        details: [['Family', d.signature || 'unknown'], ['File name', d.file_name], ['File type', d.file_type],
          ['First seen', date(d.first_seen)], ['Tags', (d.tags || []).join(', ')], ['Delivery', d.delivery_method]].filter(([, x]) => x),
        link: `https://bazaar.abuse.ch/sample/${d.sha256_hash}/`,
        meta: {
          families: d.signature ? [d.signature] : [], tags: d.tags || [],
          md5: d.md5_hash, sha1: d.sha1_hash, sha256: d.sha256_hash, size: d.file_size, fileType: d.file_type,
          name: d.file_name, firstSeen: date(d.first_seen), lastSeen: date(d.last_seen), delivery: d.delivery_method,
        },
      };
    },
  },

  // Known-good file database (NSRL, vendor/OS packages). No API key needed.
  circl: {
    name: 'CIRCL hashlookup', key: null, types: ['sha256', 'sha1', 'md5'],
    async lookup(type, v) {
      const link = `https://hashlookup.circl.lu/lookup/${type}/${v}`;
      const r = await request(link);
      if (r.status === 404) return { status: 'not_found', summary: 'Not in the known-good file database', link };
      if (r.status !== 200) return { ...fail(r.status, r.body), link };
      const d = r.body;
      const product = d.ProductCode?.ProductName || d.PackageName || '';
      const trust = d['hashlookup:trust'];
      if (d.KnownMalicious) {
        return { status: 'malicious', summary: `Flagged as known malicious (${d.KnownMalicious})`, link, details: [['Source', d.KnownMalicious]] };
      }
      return {
        status: 'clean',
        summary: `Known legitimate file${product ? `: ${product}` : ''} (${d.source || 'hashlookup'})`,
        details: [['File name', d.FileName], ['Product', product], ['Version', d.ProductCode?.ProductVersion || d.PackageVersion],
          ['Source', d.source || d.db], ['Trust score', trust != null ? `${trust}/100` : '']].filter(([, x]) => x),
        link,
        meta: { knownGood: true, product, fileName: d.FileName, trust, source: d.source || d.db },
      };
    },
  },

  // YARA rule matches and ClamAV results for samples submitted to abuse.ch YARAify.
  yaraify: {
    name: 'YARAify', key: 'abusech', types: ['sha256', 'sha1', 'md5'],
    async lookup(type, v) {
      const r = await request('https://yaraify-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { 'Auth-Key': KEYS.abusech, 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: 'lookup_hash', search_term: v }),
      });
      if (r.status !== 200) return { ...fail(r.status, r.body) };
      if (r.body.query_status !== 'ok') {
        return /not_found|no_results/.test(r.body.query_status)
          ? { status: 'not_found', summary: 'No YARAify scan for this file' }
          : { status: 'error', summary: String(r.body.query_status) };
      }
      const d = r.body.data;
      const sha256 = d.metadata?.sha256_hash || v;
      const link = `https://yaraify.abuse.ch/sample/${sha256}/`;
      const tasks = d.tasks || [];
      const rules = uniq(tasks.flatMap(t => (t.static_results || []).map(x => x.rule_name)).filter(Boolean));
      const clamav = uniq(tasks.flatMap(t => t.clamav_results || []).filter(Boolean));
      // Many public YARA rules are generic (packers, crypto constants), so rule hits alone are only informational.
      return {
        status: clamav.length ? 'suspicious' : 'info',
        summary: [clamav.length && `ClamAV: ${clamav.slice(0, 2).join(', ')}`, `${rules.length} YARA rule(s) matched`].filter(Boolean).join(' · '),
        family: '',
        details: [['YARA rules', rules.slice(0, 12).join(', ') || 'none'], ['ClamAV', clamav.join(', ') || 'clean'],
          ['First seen', d.metadata?.first_seen], ['Sightings', d.metadata?.sightings]].filter(([, x]) => x != null && x !== ''),
        link,
        meta: { yaraRules: rules, clamav, tags: rules.slice(0, 8) },
      };
    },
  },

  threatfox: {
    name: 'ThreatFox', key: 'abusech', types: ['sha256', 'md5', 'ip', 'domain'],
    async lookup(type, v) {
      const link = `https://threatfox.abuse.ch/browse.php?search=ioc%3A${encodeURIComponent(v)}`;
      const body = isHash(type) ? { query: 'search_hash', hash: v } : { query: 'search_ioc', search_term: v, exact_match: false };
      const r = await request('https://threatfox-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { 'Auth-Key': KEYS.abusech, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      });
      if (r.status !== 200) return { ...fail(r.status, r.body), link };
      if (r.body.query_status !== 'ok' || !Array.isArray(r.body.data) || !r.body.data.length) {
        return /no_result|not_found/.test(r.body.query_status) || Array.isArray(r.body.data)
          ? { status: 'not_found', summary: 'No ThreatFox IOC match', link }
          : { status: 'error', summary: String(r.body.query_status || r.body.data), link };
      }
      const d = r.body.data;
      const family = d[0].malware_printable || '';
      return {
        status: 'malicious', summary: `${d.length} IOC record(s): ${uniq(d.map(x => x.malware_printable)).join(', ')}`, family,
        details: [['Malware', uniq(d.map(x => x.malware_printable)).join(', ')], ['Threat type', uniq(d.map(x => x.threat_type_desc || x.threat_type)).join(', ')],
          ['Confidence', `${Math.max(...d.map(x => x.confidence_level || 0))}%`], ['First seen', date(d[d.length - 1].first_seen)]],
        link,
        meta: {
          families: uniq(d.map(x => x.malware_printable)), tags: uniq(d.flatMap(x => x.tags || [])),
          threatTypes: uniq(d.map(x => x.threat_type_desc || x.threat_type)),
          related: uniq(d.map(x => x.ioc)).filter(x => x.toLowerCase() !== v).slice(0, 20),
        },
      };
    },
  },

  urlhaus: {
    name: 'URLhaus', key: 'abusech', types: ['ip', 'domain'],
    async lookup(type, v) {
      const link = `https://urlhaus.abuse.ch/host/${encodeURIComponent(v)}/`;
      const r = await request('https://urlhaus-api.abuse.ch/v1/host/', {
        method: 'POST', headers: { 'Auth-Key': KEYS.abusech }, body: new URLSearchParams({ host: v }),
      });
      if (r.status !== 200) return { ...fail(r.status, r.body), link };
      if (r.body.query_status !== 'ok') {
        return /no_results|not_found/.test(r.body.query_status)
          ? { status: 'not_found', summary: 'Not a known malware distribution host', link }
          : { status: 'error', summary: String(r.body.query_status), link };
      }
      const urls = r.body.urls || [];
      const online = urls.filter(u => u.url_status === 'online').length;
      const n = Number(r.body.url_count) || urls.length;
      return {
        status: n ? 'malicious' : 'clean', summary: `${n} malware URL(s) hosted, ${online} online`,
        family: uniq(urls.flatMap(u => u.tags || []))[0] || '',
        details: [['Malware URLs', String(n)], ['Online now', String(online)], ['First seen', date(r.body.firstseen)],
          ['Tags', uniq(urls.flatMap(u => u.tags || [])).slice(0, 8).join(', ')]].filter(([, x]) => x),
        link,
        meta: { tags: uniq(urls.flatMap(u => u.tags || [])), urls: urls.slice(0, 20).map(u => u.url).filter(Boolean) },
      };
    },
  },

  otx: {
    name: 'AlienVault OTX', key: 'otx', types: ['sha256', 'sha1', 'md5', 'ip', 'domain'],
    async lookup(type, v) {
      const section = type === 'ip' ? (net.isIPv6(v) ? 'IPv6' : 'IPv4') : type === 'domain' ? 'domain' : 'file';
      const link = `https://otx.alienvault.com/indicator/${type === 'ip' ? 'ip' : section}/${encodeURIComponent(v)}`;
      const r = await request(`https://otx.alienvault.com/api/v1/indicators/${section}/${encodeURIComponent(v)}/general`,
        { headers: { 'X-OTX-API-KEY': KEYS.otx } });
      if (r.status === 404) return { status: 'not_found', summary: 'Not found in OTX', link };
      if (r.status !== 200) return { ...fail(r.status, r.body), link };
      const p = r.body.pulse_info || {};
      const pulses = p.pulses || [];
      const count = p.count || pulses.length;
      if (!count) return { status: 'not_found', summary: 'No OTX pulses reference this indicator', link };
      const families = uniq(pulses.flatMap(x => (x.malware_families || [])
        .map(f => (typeof f === 'string' ? f : f?.display_name || f?.name || f?.id || '')))).filter(f => typeof f === 'string');
      // OTX display names already start with the technique id ("T1082 - System Information Discovery").
      const attack = uniq(pulses.flatMap(x => (x.attack_ids || []).map(t => (t.display_name?.startsWith(t.id) ? t.display_name : `${t.id} ${t.display_name || ''}`.trim()))));
      // Pulse names and actors are free text from the community: de-duplicated and kept short for the report.
      const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
      const names = uniq(pulses.map(x => (x.name || '').trim()).filter(Boolean));
      const actors = uniq(pulses.map(x => (x.adversary || '').trim()).filter(Boolean));
      return {
        status: 'suspicious', summary: `Referenced in ${count} threat pulse(s)`, family: families[0] || '',
        details: [['Pulses', names.slice(0, 3).map(x => clip(x, 70)).join(' / ')], ['Malware families', families.slice(0, 5).map(x => clip(x, 50)).join(', ')],
          ['Threat actors', actors.slice(0, 3).map(x => clip(x, 50)).join(', ')], ['MITRE ATT&CK', attack.slice(0, 6).join(', ')]].filter(([, x]) => x),
        link,
        meta: {
          pulseCount: count, families, actors,
          tags: uniq(pulses.flatMap(x => x.tags || [])).slice(0, 30),
          attack: uniq(pulses.flatMap(x => (x.attack_ids || []).map(t => JSON.stringify({ id: t.id, name: t.display_name || t.name || '' }))))
            .map(s => JSON.parse(s)).slice(0, 20),
          pulses: pulses.slice(0, 10).map(x => ({ id: x.id, name: x.name, created: date(x.created) })),
        },
      };
    },
  },

  abuseipdb: {
    name: 'AbuseIPDB', key: 'abuseipdb', types: ['ip'],
    async lookup(type, v) {
      const link = `https://www.abuseipdb.com/check/${encodeURIComponent(v)}`;
      const r = await request(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(v)}&maxAgeInDays=90`,
        { headers: { Key: KEYS.abuseipdb, Accept: 'application/json' } });
      if (r.status !== 200) return { ...fail(r.status, r.body), link };
      const d = r.body.data;
      const score = d.abuseConfidenceScore;
      return {
        status: score >= 75 ? 'malicious' : score >= 25 ? 'suspicious' : 'clean',
        summary: `Abuse confidence ${score}%, ${d.totalReports} report(s) in 90 days`,
        details: [['Abuse score', `${score}%`], ['Reports (90d)', String(d.totalReports)], ['Country', d.countryCode],
          ['ISP', d.isp], ['Usage type', d.usageType], ['Domain', d.domain], ['Last reported', date(d.lastReportedAt)]].filter(([, x]) => x),
        link,
        meta: {
          abuseScore: score, reports: d.totalReports, country: d.countryCode, isp: d.isp, usage: d.usageType,
          domain: d.domain, hostnames: d.hostnames || [], isTor: d.isTor, lastSeen: date(d.lastReportedAt),
        },
      };
    },
  },

  hybrid: {
    name: 'Hybrid Analysis', key: 'hybrid', types: ['sha256', 'sha1', 'md5'],
    async lookup(type, v) {
      const link = `https://www.hybrid-analysis.com/search?query=${v}`;
      const headers = { 'api-key': KEYS.hybrid, 'User-Agent': 'Falcon Sandbox', Accept: 'application/json' };
      let r = await request(`https://www.hybrid-analysis.com/api/v2/search/hash?hash=${v}`, { headers });
      if (r.status === 405) {
        r = await request('https://www.hybrid-analysis.com/api/v2/search/hash',
          { method: 'POST', headers: { ...headers, 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ hash: v }) });
      }
      if (r.status === 404) return { status: 'not_found', summary: 'No sandbox reports', link };
      if (r.status !== 200) return { ...fail(r.status, r.body), link };
      const reports = Array.isArray(r.body) ? r.body : r.body.reports || [];
      if (!reports.length) return { status: 'not_found', summary: 'No sandbox reports', link };
      // Only finished runs have a verdict. Runs often disagree, so report the split:
      // malicious only when every finished run says so, mixed results are "suspicious".
      const rank = v => ({ malicious: 3, suspicious: 2, 'no specific threat': 1, whitelisted: 0 }[String(v || '').toLowerCase()] ?? -1);
      const done = reports.filter(x => x.verdict);
      const top = reports.reduce((a, b) => (rank(b.verdict) > rank(a.verdict) ? b : a));
      const bad = done.filter(x => rank(x.verdict) >= 2);
      const malRuns = done.filter(x => rank(x.verdict) === 3).length;
      const status = !done.length ? 'info'
        : malRuns === done.length ? 'malicious'
          : bad.length ? 'suspicious' : 'clean';
      const split = uniq(done.map(x => x.verdict)).map(v => `${done.filter(x => x.verdict === v).length}× ${v}`).join(', ');
      return {
        status,
        summary: done.length ? `${done.length} finished sandbox run(s): ${split}` : `${reports.length} sandbox report(s), none finished with a verdict`,
        family: top.vx_family || '',
        details: [['Runs', split], ['Flagged in', uniq(bad.map(x => x.environment_description)).join(', ')],
          ['Family', top.vx_family]].filter(([, x]) => x),
        link,
        meta: { families: top.vx_family ? [top.vx_family] : [], verdict: top.verdict, reports: reports.length, maliciousRuns: malRuns, finishedRuns: done.length },
      };
    },
  },
};

// ---------- Enrichment ----------
// Results are cached on disk (cache/intel-cache.json) so restarts don't spend API quota again.
// Hash verdicts change slowly (24 h); IP/domain reputation changes faster (6 h).
const cache = new Map();
const CACHE_FILE = path.join(__dirname, 'cache', 'intel-cache.json');
const CACHE_MAX = 5000;
const ttlFor = type => (type === 'ip' || type === 'domain' ? 6 : 24) * 3600000;
let saveTimer = null;

// In demo mode the cache stays in memory: no real lookups are read from or written to disk.
function loadCache() {
  if (demo.enabled) return;
  try {
    const j = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
    const now = Date.now();
    for (const [k, e] of Object.entries(j.entries || {})) if (now - e.at < e.ttl) cache.set(k, e);
    if (j.vt?.day === utcDay()) { vt.day = j.vt.day; vt.used = j.vt.used || 0; }
  } catch { /* no cache yet */ }
}

function saveCache() {
  if (demo.enabled) return;
  const now = Date.now();
  for (const [k, e] of cache) if (now - e.at >= e.ttl) cache.delete(k);
  if (cache.size > CACHE_MAX) {
    [...cache.entries()].sort((a, b) => a[1].at - b[1].at).slice(0, cache.size - CACHE_MAX).forEach(([k]) => cache.delete(k));
  }
  try {
    fs.mkdirSync(path.dirname(CACHE_FILE), { recursive: true });
    fs.writeFileSync(CACHE_FILE + '.tmp', JSON.stringify({ vt: { day: vt.day, used: vt.used }, entries: Object.fromEntries(cache) }));
    fs.renameSync(CACHE_FILE + '.tmp', CACHE_FILE);
  } catch (e) {
    console.error('Could not save cache:', e.message);
  }
}
function saveCacheSoon() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(saveCache, 1500);
}

async function runSource(id, type, v, fresh) {
  const src = SOURCES[id];
  if (!hasKey(src)) return { id, source: src.name, status: 'skipped', summary: `No API key (set ${ENV_NAME[src.key]} in .env)` };
  const ck = `${id}:${v.toLowerCase()}`;
  const hit = cache.get(ck);
  if (!fresh && hit && Date.now() - hit.at < hit.ttl) return { ...hit.result, cached: true };
  let result;
  try {
    // DEMO=1: canned answers from demo.js, no request to the source.
    result = { id, source: src.name, ...(demo.enabled ? demo.intel(id, type, v) : await src.lookup(type, v)) };
  } catch (e) {
    result = { id, source: src.name, status: 'error', summary: e.name === 'TimeoutError' ? 'Timed out' : e.message };
  }
  result.checkedAt = new Date().toISOString();
  if (result.status !== 'error') {
    cache.set(ck, { at: Date.now(), ttl: ttlFor(type), result });
    saveCacheSoon();
  }
  return result;
}

// Curated malware databases and broad multi-engine consensus are strong evidence;
// a single sandbox run or community pulses are not enough on their own.
const STRONG = new Set(['virustotal', 'malwarebazaar', 'threatfox', 'urlhaus', 'abuseipdb']);

function combine(sources) {
  const live = sources.filter(s => s.status !== 'skipped' && s.status !== 'error');
  const n = st => live.filter(s => s.status === st).length;
  const mal = n('malicious');
  const sus = n('suspicious');
  const strongMal = live.some(s => s.status === 'malicious' && STRONG.has(s.id));
  const label = strongMal || mal >= 2 ? 'Malicious'
    : mal + sus ? 'Suspicious'
      : n('clean') ? 'No detections' : live.length ? 'Unknown' : 'Not checked';
  return { label, flagged: mal + sus, checked: live.length, family: sources.map(s => s.family).find(Boolean) || '' };
}

async function enrich(iocs, fresh = false) {
  const valid = [];
  const rejected = [];
  for (const raw of iocs.slice(0, 20)) {
    const v = String(raw).trim().toLowerCase();
    const type = classify(v);
    if (!type) rejected.push({ ioc: raw, reason: 'Not a hash, IP or domain' });
    else if (isPrivate(type, v)) rejected.push({ ioc: raw, reason: 'Private/internal: not sent to external services' });
    else if (!valid.some(x => x.v === v)) valid.push({ v, type });
  }
  // All IOCs run in parallel; the VirusTotal queue keeps VT within its rate limit.
  const results = await Promise.all(valid.map(async ({ v, type }) => {
    const ids = Object.keys(SOURCES).filter(id => SOURCES[id].types.includes(type));
    const sources = await Promise.all(ids.map(id => runSource(id, type, v, fresh)));
    return { ioc: v, type, verdict: combine(sources), sources };
  }));
  return { results, rejected };
}

module.exports = { SOURCES, hasKey, classify, isPrivate, combine, enrich, loadCache, saveCache, vtInfo, cache, request };
