// Threat intel in the browser: IOC classification, the lookup analysis (verdict, confidence, indicators), and the
// lookup history kept in this browser (same keys as the old front end: ndr.history, ndr.seq).
import { createStore } from '@/lib/store';
import { local } from '@/lib/ndr';
import { downloadCsv, todayWib, fmtDate } from '@/lib/format';
import { toast } from '@/lib/toast';

export type IocType = 'sha256' | 'sha1' | 'md5' | 'ip' | 'domain';
export const TYPE_LABEL: Record<string, string> = { sha256: 'SHA-256', sha1: 'SHA-1', md5: 'MD5', ip: 'IP address', domain: 'Domain' };
export const TYPE_SHORT: Record<string, string> = { sha256: 'Hash', sha1: 'Hash', md5: 'Hash', ip: 'IP', domain: 'Domain' };

export function classifyIoc(v: string): IocType | null {
  if (/^[a-f0-9]{64}$/i.test(v)) return 'sha256';
  if (/^[a-f0-9]{40}$/i.test(v)) return 'sha1';
  if (/^[a-f0-9]{32}$/i.test(v)) return 'md5';
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (/^[0-9a-f:]+$/i.test(v) && v.includes(':'))) return 'ip';
  if (/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v)) return 'domain';
  return null;
}
/** Accepts defanged input (1.2.3[.]4, hxxp://...) and full URLs (reduced to their host). */
export function normalizeIoc(s: string) {
  let v = s.trim().replace(/\[\.\]|\(\.\)/g, '.').replace(/^hxxp/i, 'http').replace(/^\[|\]$/g, '');
  if (/^https?:\/\//i.test(v)) { try { v = new URL(v).hostname.replace(/^\[|\]$/g, ''); } catch { /* keep as is */ } }
  return v.toLowerCase();
}
export const uniqi = (arr: unknown[]) => {
  const seen = new Set<string>();
  return arr.filter((x): x is string => Boolean(x) && typeof x === 'string' && !seen.has(x.toLowerCase()) && Boolean(seen.add(x.toLowerCase())));
};

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Meta = Record<string, any>;
export type SourceResult = { id: string; source: string; status: string; summary?: string; link?: string; details?: [string, string][]; checkedAt?: string; cached?: boolean; meta?: Meta };
export type IntelResult = { ioc: string; type: string; verdict: { label: string; flagged: number; checked: number; family?: string }; sources: SourceResult[] };
export type EnrichResponse = { results: IntelResult[]; rejected: { ioc: string; reason: string }[] };

export const SOURCE_ABBR: Record<string, string> = { virustotal: 'VT', malwarebazaar: 'MB', threatfox: 'TF', urlhaus: 'UH', otx: 'OTX', abuseipdb: 'AB', hybrid: 'HA', circl: 'CL', yaraify: 'YR' };
export const SOURCE_STATUS_LABEL: Record<string, string> = {
  malicious: 'Malicious', suspicious: 'Suspicious', clean: 'Benign', not_found: 'Not found', info: 'Inconclusive', error: 'Error', skipped: 'No API key',
};
export const SIGNUP: Record<string, string> = {
  virustotal: 'https://www.virustotal.com/gui/join-us', malwarebazaar: 'https://auth.abuse.ch/', threatfox: 'https://auth.abuse.ch/', urlhaus: 'https://auth.abuse.ch/',
  otx: 'https://otx.alienvault.com/accounts/signup', abuseipdb: 'https://www.abuseipdb.com/register', hybrid: 'https://www.hybrid-analysis.com/signup',
  circl: 'https://hashlookup.circl.lu/', yaraify: 'https://yaraify.abuse.ch/',
};

export type Analysis = ReturnType<typeof analyze>;
export function analyze(r: IntelResult) {
  const S = Object.fromEntries(r.sources.map(s => [s.id, s]));
  const m = (id: string): Meta => S[id]?.meta || {};
  const vt = m('virustotal'), mb = m('malwarebazaar'), tf = m('threatfox'), otx = m('otx'), ha = m('hybrid'), ab = m('abuseipdb'), uh = m('urlhaus');

  const counts = { malicious: 0, suspicious: 0, benign: 0, inconclusive: 0, unavailable: 0 };
  for (const s of r.sources) {
    if (s.status === 'malicious') counts.malicious++;
    else if (s.status === 'suspicious') counts.suspicious++;
    else if (s.status === 'clean') counts.benign++;
    else if (s.status === 'not_found' || s.status === 'info') counts.inconclusive++;
    else counts.unavailable++;
  }
  // Confidence = how strongly the sources that gave an opinion agree with the overall verdict.
  const opinions = counts.malicious + counts.suspicious + counts.benign;
  const label = r.verdict.label;
  let conf = 0;
  if (opinions) {
    if (label === 'Malicious') conf = (counts.malicious + 0.5 * counts.suspicious) / opinions;
    else if (label === 'Suspicious') conf = counts.suspicious / opinions;
    else if (label === 'No detections') conf = counts.benign / opinions;
  }
  const confidence = Math.round(conf * 100);
  const level = !confidence ? 'No' : confidence >= 75 ? 'High' : confidence >= 50 ? 'Medium' : 'Low';

  // Curated sources first; OTX community pulses are noisy, so only a few of theirs.
  const families = uniqi([...(vt.families || []), ...(mb.families || []), ...(tf.families || []), ...(ha.families || []), ...(otx.families || []).slice(0, 5)]).slice(0, 10);
  const tags = uniqi([...(mb.tags || []), ...(tf.tags || []), ...(uh.tags || []), ...(vt.tags || []), ...(otx.tags || []).slice(0, 12)]);
  const hashes = {
    md5: vt.md5 || mb.md5 || (r.type === 'md5' ? r.ioc : ''),
    sha1: vt.sha1 || mb.sha1 || (r.type === 'sha1' ? r.ioc : ''),
    sha256: vt.sha256 || mb.sha256 || (r.type === 'sha256' ? r.ioc : ''),
  } as Record<string, string>;
  const related: string[] = [...(tf.related || []), ...(uh.urls || [])];
  const ips = uniqi([r.type === 'ip' ? r.ioc : '', ...related.map(x => x.replace(/:\d+$/, '')).filter(x => classifyIoc(x) === 'ip')]);
  const urls = uniqi(related.filter(x => /^https?:\/\//i.test(x)));
  const domains = uniqi([r.type === 'domain' ? r.ioc : '', ab.domain, ...(ab.hostnames || []), ...related.filter(x => classifyIoc(x) === 'domain')]);

  return {
    counts, confidence, level, families, tags, hashes, ips, urls, domains,
    responded: r.sources.filter(s => s.status !== 'skipped' && s.status !== 'error').length,
    categories: (vt.categories || []) as string[], threatTypes: (tf.threatTypes || []) as string[],
    knownMalware: S.malwarebazaar?.status === 'malicious',
    file: {
      name: vt.name || mb.name, names: (vt.names || []) as string[], size: vt.size || mb.size, type: vt.fileType || mb.fileType,
      firstSeen: vt.firstSeen || mb.firstSeen, lastSeen: vt.lastSeen || mb.lastSeen, signed: vt.signed as boolean | undefined, signers: vt.signers as string | undefined, delivery: mb.delivery,
    },
    net: {
      country: vt.country || ab.country, asOwner: vt.asOwner, asn: vt.asn, network: vt.network, isp: ab.isp,
      usage: ab.usage, abuseScore: ab.abuseScore as number | undefined, reports: ab.reports, isTor: ab.isTor as boolean | undefined,
      registrar: vt.registrar, created: vt.created, categories: (vt.domainCategories || []) as string[],
    },
    ttps: (otx.attack || []) as { id: string; name?: string }[], actors: (otx.actors || []) as string[],
    pulses: (otx.pulses || []) as { id: string; name: string }[],
  };
}

export function summaryText(r: IntelResult, a: Analysis) {
  const lines = [`IOC: ${r.ioc} (${TYPE_LABEL[r.type] || r.type})`,
    `Verdict: ${r.verdict.label} (${a.level} confidence${a.confidence ? `, ${a.confidence}%` : ''}; ${r.verdict.flagged}/${r.verdict.checked} sources flag it)`];
  if (a.families.length) lines.push(`Malware family: ${a.families.join(', ')}`);
  for (const s of r.sources.filter(x => x.status !== 'skipped')) lines.push(`- ${s.source}: ${SOURCE_STATUS_LABEL[s.status]}. ${s.summary || ''}`);
  if (a.ttps.length) lines.push(`MITRE ATT&CK: ${a.ttps.map(t => t.id).join(', ')}`);
  lines.push('', 'Prepared by: Alkern NDR');
  return lines.join('\n');
}

// ---------- Lookup history (this browser only) ----------
export type HistoryEntry = {
  id: string; ioc: string; type: string; checkedAt: string; label: string; confidence: number; level: string; family: string;
  flagged: number; checked: number; note: string; result: IntelResult;
};
const hist = createStore<{ list: HistoryEntry[] }>({ list: local.get<HistoryEntry[]>('history', []) });
const save = (list: HistoryEntry[]) => {
  // Keep the newest 200; drop more if browser storage is full.
  for (let n = 200; n > 0 && !local.set('history', list.slice(0, n)); n = Math.floor(n / 2));
  hist.set({ list: local.get<HistoryEntry[]>('history', list) });
};
export const History = {
  use: () => hist.use().list,
  all: () => hist.get().list,
  find: (id: string) => hist.get().list.find(e => e.id === id),
  add: (e: HistoryEntry) => save([e, ...hist.get().list.filter(x => x.id !== e.id)]),
  update: (id: string, patch: Partial<HistoryEntry>) => save(hist.get().list.map(e => (e.id === id ? { ...e, ...patch } : e))),
  remove: (id: string) => save(hist.get().list.filter(e => e.id !== id)),
  clear: () => save([]),
};

/** Lookup ID "#<yyyymmdd>-0001": a per-day sequence (WIB day). */
export function nextLookupId() {
  const day = todayWib().replace(/-/g, '');
  const seq = local.get<{ day?: string; n?: number }>('seq', {});
  const n = seq.day === day ? (seq.n || 0) + 1 : 1;
  local.set('seq', { day, n });
  return `#${day}-${String(n).padStart(4, '0')}`;
}

export function exportHistory() {
  const list = History.all();
  if (!list.length) return toast('History is empty');
  downloadCsv(`ndr-ops-history-${todayWib()}.csv`,
    [['id', 'Lookup ID'], ['ioc', 'IOC'], ['type', 'Type'], ['label', 'Verdict'], ['confidence', 'Confidence %'], ['flags', 'Sources flagging'], ['family', 'Family'], ['when', 'Checked at (WIB)'], ['note', 'Note']],
    list.map(e => ({ ...e, type: TYPE_LABEL[e.type] || e.type, flags: `${e.flagged}/${e.checked}`, when: fmtDate(e.checkedAt) })));
}
