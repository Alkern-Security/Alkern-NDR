'use strict';
// Sync: every RevealX device active in the period against every
// SentinelOne agent, read-only on both sides. Match: MAC first, then the device's own hostname, then IP (DHCP IPs move).
const s1 = require('./s1.js');
const eh = require('./extrahop.js');

const TTL = 15 * 60e3;
let idx = null, pending = null;

// "nb-146-0523.corp.example" / "NB\-146\-0523" → "nb-146-0523"
const shortName = n => String(n || '').replace(/\\/g, '').trim().toLowerCase().split('.')[0];
const isIpName = n => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(n || '').trim());
const normMac = m => String(m || '').toLowerCase().replace(/[^0-9a-f]/g, '');

function agentSummary(a) {
  const ips = [...new Set([...(a.networkInterfaces || []).flatMap(n => n.inet || []), a.lastIpToMgmt].filter(Boolean))];
  return {
    id: a.id, name: a.computerName, os: a.osName || '', site: a.siteName || '', group: a.groupName || '', version: a.agentVersion || '',
    infected: Boolean(a.infected), activeThreats: Number(a.activeThreats) || 0, active: Boolean(a.isActive), lastActive: a.lastActiveDate || '',
    ips, macs: [...new Set((a.networkInterfaces || []).map(n => normMac(n.physical)).filter(m => m && m !== '000000000000'))],
  };
}

/** Lookup maps from agent summaries. Pure: tested. */
function buildIndex(agents) {
  const byName = new Map(), byIp = new Map(), byMac = new Map();
  for (const a of agents) {
    if (a.name) byName.set(shortName(a.name), a);
    for (const ip of a.ips) if (!byIp.has(ip) || a.active) byIp.set(ip, a);
    for (const m of a.macs) byMac.set(m, a);
  }
  return { at: Date.now(), count: agents.length, agents, byName, byIp, byMac };
}

/** Every S1 agent (1,000 per page, 20,000 at most), cached 15 minutes. */
async function index() {
  if (idx && Date.now() - idx.at < TTL) return idx;
  if (pending) return pending;
  pending = (async () => {
    const all = [];
    let cursor;
    for (let page = 0; page < 20; page++) {
      const j = await s1.rest('agents', { limit: 1000, cursor, sortBy: 'computerName' });
      all.push(...(j.data || []).map(agentSummary));
      cursor = j.pagination?.nextCursor;
      if (!cursor) break;
    }
    idx = buildIndex(all);
    return idx;
  })().finally(() => { pending = null; });
  return pending;
}

/** The S1 agent for a device or address: MAC, then hostname, then IP. Pure given the index. */
function match(ix, { mac, name, ip }) {
  const m = normMac(mac);
  if (m && ix.byMac.has(m)) return { agent: ix.byMac.get(m), by: 'MAC' };
  for (const n of [].concat(name || [])) {
    if (n && !isIpName(n) && ix.byName.has(shortName(n))) return { agent: ix.byName.get(shortName(n)), by: 'hostname' };
  }
  if (ip && ix.byIp.has(ip)) return { agent: ix.byIp.get(ip), by: 'IP' };
  return null;
}

/** Hostnames to try for a device. DHCP / NetBIOS names come from the device itself; the DNS name is a PTR lookup that
 * RevealX keeps after the IP moves to another host (a phone named after the laptop whose old DHCP lease it got), so it is
 * used only when the device has no name of its own, and that match is weak ("DNS"). */
function deviceNames(d) {
  const ok = n => n && !isIpName(n);
  const own = [d.dhcp, d.netbios].filter(ok);
  if (own.length) return { names: own, weak: false };
  // A custom / discovered name that is not just the DNS name or a RevealX placeholder ("Device 569e…", "VPN Client 10.…").
  if (ok(d.name) && !/^(Device [0-9a-f]+|VPN Client .*)$/i.test(d.name) && (!d.dns || shortName(d.name) !== shortName(d.dns))) return { names: [d.name], weak: false };
  return { names: [d.dns, d.name].filter(ok), weak: true };
}
/** match() for a device record, with the DNS-only hostname match marked as "DNS". */
function matchDevice(ix, d) {
  const { names, weak } = deviceNames(d);
  const r = match(ix, { mac: d.mac, name: names, ip: d.ip });
  return r && r.by === 'hostname' && weak ? { ...r, by: 'DNS' } : r;
}

// Roles that should carry an agent (PCs, servers); printers, phones and network gear should not. VPN clients are left out:
// RevealX sees only a pool address, no name or MAC to tell a company laptop from a personal one.
const ENDPOINT_ROLE = /^(pc|laptop|domain_controller|db|server|[a-z_]*_server)$/;
const WEAK = new Set(['IP', 'DNS']);

/** Pairs devices with agents. Pure given the index: tested.
 * Flags: silent (agent has not checked in during the period while the device was active; never on a weak match), threat,
 * name (matched by MAC but the device reports another hostname), ip / dns (weak: IP-only, or only the DNS PTR name). */
function reconcile(ix, devices, { days = 7, now = Date.now() } = {}) {
  const from = now - days * 86400e3;
  const seen = new Map(); // agent id → device count
  const dev = d => ({ id: d.id, name: d.name, ip: d.ip, mac: d.mac, role: d.role, roleId: d.roleId, vendor: d.vendor, lastSeen: d.lastSeen, critical: d.critical });
  const agt = a => ({ id: a.id, name: a.name, os: a.os, site: a.site, version: a.version, active: a.active, lastActive: a.lastActive,
    infected: a.infected, activeThreats: a.activeThreats, ips: a.ips.slice(0, 4) });
  const rows = [];
  for (const d of devices) {
    const r = matchDevice(ix, d);
    const endpoint = ENDPOINT_ROLE.test(d.roleId || '');
    if (!r) { rows.push({ kind: 'ndr', device: dev(d), endpoint, flags: [] }); continue; }
    const a = r.agent, flags = [];
    seen.set(a.id, (seen.get(a.id) || 0) + 1);
    if (!WEAK.has(r.by) && (Date.parse(a.lastActive) || 0) < from) flags.push('silent');
    if (a.infected || a.activeThreats) flags.push('threat');
    const own = deviceNames(d);
    if (r.by === 'MAC' && !own.weak && own.names.length && !own.names.map(shortName).includes(shortName(a.name))) flags.push('name');
    if (r.by === 'IP') flags.push('ip');
    if (r.by === 'DNS') flags.push('dns');
    rows.push({ kind: 'matched', device: dev(d), agent: agt(a), by: r.by, endpoint, flags });
  }
  for (const a of ix.agents || []) if (!seen.has(a.id)) rows.push({ kind: 's1', agent: agt(a), flags: a.infected || a.activeThreats ? ['threat'] : [] });
  for (const r of rows) if (r.agent && seen.get(r.agent.id) > 1) r.shared = seen.get(r.agent.id);
  const n = f => rows.filter(f).length;
  return {
    days, agents: ix.count, devices: devices.length,
    matched: n(r => r.kind === 'matched'), agentsMatched: seen.size,
    ndrOnly: n(r => r.kind === 'ndr'), ndrOnlyEndpoints: n(r => r.kind === 'ndr' && r.endpoint), s1Only: n(r => r.kind === 's1'),
    silent: n(r => r.flags.includes('silent')), threats: n(r => r.kind === 'matched' && r.flags.includes('threat')),
    nameDiff: n(r => r.flags.includes('name')), ipOnly: n(r => r.flags.includes('ip')), dnsOnly: n(r => r.flags.includes('dns')),
    rows,
  };
}

async function sync(days, fresh = false) {
  if (fresh) idx = null;
  const [ix, inv] = await Promise.all([index(), eh.inventory(days, fresh)]);
  return { ...reconcile(ix, inv.devices, { days: inv.days }), capped: inv.capped, at: inv.at };
}

module.exports = { agentSummary, buildIndex, index, match, matchDevice, deviceNames, shortName, reconcile, sync };
