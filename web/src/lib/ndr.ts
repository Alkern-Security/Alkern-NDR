// NDR vocabulary shared by the pages: server answer shapes (server.js → extrahop.js), browser storage, triage playbook,
// detection Markdown, and the status query.
import { useQuery } from '@tanstack/react-query';
import { getJson } from '@/lib/api';
import { createStore } from '@/lib/store';

// ---------- Shapes ----------
export type Participant = {
  role: string; kind: 'device' | 'ipaddr'; deviceId: number | null; name: string; ip: string; mac: string; vendor: string; deviceRole: string;
  hostname: string; external: boolean; critical: boolean; link: string; scanner: string; endpoint: string; username: string;
};
export type Mitre = { id: string; name: string };
export type Detection = {
  id: number; title: string; type: string; typeName: string; risk: number | null; band: string; categories: string[]; categoryLabels: string[];
  security: boolean; status: string | null; statusLabel: string; open: boolean; resolution: string; assignee: string; ticketId: string;
  start: string | null; end: string | null; updated: string | null; tactics: Mitre[]; techniques: Mitre[];
  offenders: Participant[]; victims: Participant[]; participants: Participant[]; userCreated: boolean; recommended: boolean; tunedBy: string; link: string;
};
export type DetectionDetail = Detection & { description: string; properties: Record<string, unknown>; iocs: string[]; related: Detection[] };
export type DetectionList = { total: number; offset: number; days: number; capped: boolean; cachedAt: string; items: Detection[]; console: string };

export type Device = {
  id: number; name: string; ip: string; ip6: string; mac: string; vendor: string; role: string; roleId: string; model: string; deviceClass: string;
  dns: string; dhcp: string; netbios: string; cdp: string; vlan: number | string; analysis: string; critical: boolean; watchlist: boolean; l3: boolean;
  cloud: string; vpc: string; subnet: string; discovered: string | null; lastSeen: string | null; description: string; link: string;
  detections?: number; highRisk?: number;
};
export type DeviceList = { items: Device[]; offset: number; more: boolean; days: number; risky?: boolean };
export type DeviceDetail = Omit<Device, 'detections'> & { detections: (Detection & { as?: string })[] };

export type Entity = { name: string; ip: string; id?: number; external?: boolean; critical?: boolean; count: number };
export type Dashboard = {
  days: number; total: number; open: number; high: number; highOpen: number; victims: number; offenders: number; external: number; ops: number;
  trend: { day: string; count: number }[]; chain: { id: string; name: string; count: number }[];
  tactics: { id: string; name: string; count: number }[]; types: { id: string; name: string; count: number }[];
  bands: { name: string; count: number }[]; statuses: { name: string; count: number }[];
  topVictims: Entity[]; topOffenders: Entity[]; recent: Detection[]; capped: boolean; cachedAt: string; console: string; tunedOut?: number;
};
export type SearchResult = { term: string; devices: Device[]; deviceMore?: boolean; detections: Detection[]; detectionTotal?: number };

export type Source = { id: string; name: string; configured: boolean; free: boolean; types: string[] };
export type Status = {
  version: string; sources: Source[]; demo?: boolean;
  s1?: { configured: boolean };
  eh: { configured: boolean; mode: string; console: string | null };
  vt?: { usedToday: number; dailyLimit: number; perMinute: number; queued: number; waitSeconds?: number };
  cache?: { entries: number };
};
export const useStatus = () => useQuery({ queryKey: ['status'], queryFn: () => getJson<Status>('/api/status'), staleTime: 60_000 });

// ---------- Browser storage ----------
// Everything is saved under 'ndr.' (the same keys as the old front end, so history and settings carry over).
export const local = {
  get<T>(key: string, def: T): T {
    try { const v = localStorage.getItem('ndr.' + key); return v == null ? def : JSON.parse(v) as T; } catch { return def; }
  },
  set(key: string, v: unknown) {
    try { localStorage.setItem('ndr.' + key, JSON.stringify(v)); return true; } catch { return false; }
  },
};
export type Settings = { name: string; team: string };
const DEFAULT_SETTINGS: Settings = { name: '', team: 'Security Operations' };
export const getSettings = (): Settings => ({ ...DEFAULT_SETTINGS, ...local.get<Partial<Settings>>('settings', {}) });

// ---------- Labels ----------
export const cap1 = (s: string) => (s ? s[0].toUpperCase() + s.slice(1) : '');
/** One participant as "name (ip)". */
export const partName = (p: { name: string; ip?: string }) => `${p.name}${p.ip && !p.name.includes(p.ip) ? ` (${p.ip})` : ''}`;
export const mitreLink = (t: Mitre) => `https://attack.mitre.org/${t.id.startsWith('TA') ? 'tactics' : 'techniques'}/${t.id.replace('.', '/')}/`;
export const propValue = (v: unknown): string => (Array.isArray(v) ? v.map(propValue).join(', ') : v && typeof v === 'object' ? JSON.stringify(v) : String(v ?? ''));
export const propLabel = (k: string) => cap1(k.replace(/_/g, ' '));
export const shownProps = (p: Record<string, unknown> = {}) => Object.entries(p).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && !v.length));

export const STAGES: [string, string][] = [
  ['sec.recon', 'Reconnaissance'], ['sec.exploit', 'Exploitation'], ['sec.lateral', 'Lateral movement'], ['sec.command', 'Command & control'],
  ['sec.action', 'Actions on objective'], ['sec.exfil', 'Exfiltration'], ['sec.caution', 'Caution'], ['sec.hardening', 'Hardening'],
];
export const DEVICE_ROLES: [string, string][] = [
  ['pc', 'PC'], ['server', 'Server'], ['gateway', 'Gateway'], ['firewall', 'Firewall'], ['load_balancer', 'Load balancer'], ['dns_server', 'DNS server'],
  ['domain_controller', 'Domain controller'], ['db_server', 'Database server'], ['file_server', 'File server'], ['http_server', 'HTTP server'],
  ['vpn_gateway', 'VPN gateway'], ['vpn_client', 'VPN client'], ['nat_gateway', 'NAT gateway'], ['mobile_device', 'Mobile device'], ['printer', 'Printer'],
  ['voip_phone', 'VoIP phone'], ['medical_device', 'Medical device'], ['other', 'Other'],
];

// ---------- Triage playbook (drawer and incident report) ----------
const NDR_PLAYBOOK: Record<string, string[]> = {
  'sec.recon': ['Confirm whether the offender is an approved scanner (vulnerability scanner, monitoring, asset discovery); if so, tune the detection in RevealX.',
    'If not approved: find the owner and the process generating the scan on the offender (check it in your EDR).',
    'Look for follow-on exploitation or logins from the same offender in the related detections.'],
  'sec.exploit': ['Check whether the victim runs the targeted software and is patched for the CVE named in the detection.',
    'Review the victim in EDR for new processes, services or accounts created around the detection time.',
    'If the offender is external and the attempt is not a known scanner, block it on the perimeter firewall / WAF.'],
  'sec.lateral': ['Validate the activity with the account owner or a change ticket (admin tools, software deployment, backups).',
    'Check both hosts in EDR for remote-execution tools: PsExec, WMI, WinRM, scheduled tasks, new services.',
    'If unauthorized: isolate the offender host and reset the credentials it used.'],
  'sec.command': ['Look up the destination IP / domain reputation (Enrich below) and how long the beaconing has run.',
    'Find the process making the connection on the victim in your EDR and check its file reputation.',
    'If malicious: block the destination on the firewall / proxy / DNS and isolate the host for investigation.'],
  'sec.action': ['Identify what the activity touched: file shares, databases, backups, directory services.',
    'Check for ransomware behaviour: mass SMB file renames / writes, shadow-copy deletion, ransom notes.',
    'Isolate the offender immediately if destructive activity is confirmed; escalate to incident response.'],
  'sec.exfil': ['Quantify what left: bytes transferred, destination, protocol and time window.',
    'Confirm a business purpose with the system owner (backup to cloud, partner transfer, software update).',
    'If unexplained: block the destination, preserve evidence (records / packets) and escalate; involve the DPO if personal data may be affected.'],
  'sec.caution': ['Unusual but not clearly malicious: review the context and the device role, then close or tune.'],
  'sec.hardening': ['Configuration weakness rather than an attack: open a hardening ticket for the system owner (cleartext credentials, weak ciphers, exposed services).'],
};
const PLAYBOOK_DEFAULT = ['Review the participants and their role on the network; confirm with the system owner whether the activity is expected.',
  'Correlate the victim and offender with your EDR around the detection time.',
  'Close as benign or tune the detection if expected; otherwise contain and escalate.'];
export function playbookFor(d: { categories: string[] }) {
  const steps = d.categories.filter(c => NDR_PLAYBOOK[c]).flatMap(c => NDR_PLAYBOOK[c]);
  return steps.length ? [...new Set(steps)] : PLAYBOOK_DEFAULT;
}

// ---------- Detection Markdown ----------
// Escape everything, then allow links (https only), bold, italics and code. RevealX escapes Markdown characters in names
// ("NB\-151\-0523"); single line breaks are soft wraps.
const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));
const MD_ESCAPE = /\\([\\`*_{}[\]()#+\-.!|])/g;
const softWraps = (s: string) => String(s || '').replace(/([^\n])\n(?!\n)/g, '$1 ');
export function miniMarkdown(md: string) {
  return '<p>' + esc(softWraps(md))
    .replace(/\[([^\]]+)\]\((https:\/\/[^)\s]+)\)/g, (_, t, u) => `<a class="text-primary-text hover:underline" href="${u}" target="_blank" rel="noopener">${t}</a>`)
    .replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>')
    .replace(/(^|[^*\\])\*([^*\n]+)\*/g, '$1<i>$2</i>')
    .replace(/`([^`]+)`/g, '<code class="rounded bg-surface px-1 font-mono text-[12px]">$1</code>')
    .replace(MD_ESCAPE, '$1')
    .replace(/\n{2,}/g, '</p><p class="mt-2">') + '</p>';
}
export const plainMarkdown = (md: string) => softWraps(md).replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/(^|[^\\])[*`]+/g, '$1').replace(MD_ESCAPE, '$1');

// ---------- Profile (top bar chip, report "Prepared by") ----------
export const settingsStore = createStore<Settings>(getSettings());
export function saveSettings(patch: Partial<Settings>) {
  local.set('settings', { ...local.get<Record<string, unknown>>('settings', {}), ...patch });
  settingsStore.set(patch);
}
