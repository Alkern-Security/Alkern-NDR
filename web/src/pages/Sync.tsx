// Sync (XDR): every RevealX device active in the period against every SentinelOne agent (correlate.js: MAC, then the
// device's own hostname, then IP). Server: /api/sync (read-only on both sides).
import * as React from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, RefreshCw } from 'lucide-react';
import { getJson } from '@/lib/api';
import { fmtDate, fmtN, timeAgo, downloadCsv } from '@/lib/format';
import { cn } from '@/lib/utils';
import { useStatus } from '@/lib/ndr';
import type { PageProps } from '@/lib/route';
import { Card, Toolbar, Meta, Select, Input, Button, Loading, ErrorNote, SetupCard, Table, ROW, Pill, Sub, type Tone } from '@/components/ui';
import { useDrawers } from '@/components/Drawers';

type SDev = { id: number; name: string; ip: string; mac: string; role: string; roleId: string; vendor: string; lastSeen: string; critical: boolean };
type SAgent = { id: string; name: string; os: string; site: string; version: string; active: boolean; lastActive: string; infected: boolean; activeThreats: number; ips: string[] };
type Flag = 'silent' | 'threat' | 'name' | 'ip' | 'dns';
type Row = { kind: 'matched' | 'ndr' | 's1'; device?: SDev; agent?: SAgent; by?: string; endpoint?: boolean; flags: Flag[]; shared?: number };
type SyncData = { days: number; agents: number; devices: number; matched: number; agentsMatched: number; ndrOnly: number; ndrOnlyEndpoints: number; s1Only: number;
  silent: number; threats: number; nameDiff: number; ipOnly: number; dnsOnly: number; rows: Row[]; capped: boolean; at: string };
type View = 'issues' | 'matched' | 'ndr' | 's1';

const FLAG: Record<Flag, [string, Tone, string]> = {
  silent: ['Agent silent', 'bad', 'The agent has not checked in during this period, but the device is active on the network: agent stopped, broken or removed?'],
  threat: ['XDR threats', 'bad', 'The agent is infected or has active threats'],
  name: ['Name differs', 'info', 'Matched by MAC, but RevealX knows the device under another hostname (renamed or re-imaged?)'],
  ip: ['IP only', 'neutral', 'Matched by IP only: low confidence (DHCP addresses move)'],
  dns: ['DNS only', 'neutral', 'Matched only by the DNS (PTR) name: low confidence, RevealX keeps it after the address moves to another host'],
};
const PAGE = 100;
const isIssue = (r: Row) => r.kind === 'matched' && r.flags.some(f => f !== 'ip' && f !== 'dns');

export function SyncPage(_: PageProps) {
  const st = useStatus();
  const qc = useQueryClient();
  const { openDevice } = useDrawers();
  const [days, setDays] = React.useState('7');
  const [view, setView] = React.useState<View>('issues');
  const [endpointsOnly, setEndpointsOnly] = React.useState(true);
  const [text, setText] = React.useState('');
  const [page, setPage] = React.useState(0);
  const [busy, setBusy] = React.useState(false);
  const ready = !!st.data?.eh.configured && !!st.data?.s1?.configured;
  const key = ['sync', days];
  const q = useQuery({ queryKey: key, queryFn: () => getJson<SyncData>(`/api/sync?days=${days}`), enabled: ready, staleTime: 10 * 60_000 });
  const d = q.data;
  const label = days === '1' ? '24 hours' : `${days} days`;
  const rows = React.useMemo(() => {
    if (!d) return [];
    const low = text.trim().toLowerCase();
    const score = (r: Row) => (r.flags.includes('silent') ? 2 : 0) + (r.flags.includes('threat') ? 1 : 0);
    return d.rows.filter(r => (view === 'issues' ? isIssue(r) : view === 'ndr' ? r.kind === 'ndr' && (!endpointsOnly || r.endpoint) : r.kind === view)
      && (!low || [r.device?.name, r.device?.ip, r.device?.mac, r.agent?.name, ...(r.agent?.ips ?? [])].some(x => String(x || '').toLowerCase().includes(low))))
      .sort((a, b) => (view === 'issues' ? score(b) - score(a) : 0) || String(a.device?.name ?? a.agent?.name).localeCompare(String(b.device?.name ?? b.agent?.name)));
  }, [d, view, endpointsOnly, text]);
  React.useEffect(() => setPage(0), [view, endpointsOnly, text, days]);

  if (st.isLoading) return <Loading text="Checking the server…" />;
  if (!st.data?.eh.configured) return <SetupCard />;
  if (!st.data?.s1?.configured) return <Card className="px-6 py-10 text-center text-xs text-fg-2">SentinelOne is not set up. Sync reads <code className="font-mono">S1_URL</code> and <code className="font-mono">S1_TOKEN</code> from <code className="font-mono">.env</code>; restart the app once they are set.</Card>;

  const refresh = async () => { setBusy(true); try { qc.setQueryData(key, await getJson<SyncData>(`/api/sync?days=${days}&fresh=1`)); } finally { setBusy(false); } };
  const shown = rows.slice(page * PAGE, (page + 1) * PAGE);
  const pick = (v: View, eps?: boolean) => () => { setView(v); if (eps !== undefined) setEndpointsOnly(eps); };
  const csv = () => downloadCsv('network-xdr-sync.csv',
    [['status', 'Status'], ['by', 'Matched by'], ['flags', 'Flags'], ['device', 'Device'], ['ip', 'Device IP'], ['mac', 'MAC'], ['role', 'Role'], ['vendor', 'Vendor'], ['endpoint', 'Endpoint role'],
      ['agent', 'S1 endpoint'], ['os', 'OS'], ['site', 'Site'], ['online', 'Agent online'], ['lastActive', 'Agent last active'], ['agentIps', 'Agent IPs']],
    rows.map(r => ({ status: r.kind === 'matched' ? 'Both' : r.kind === 'ndr' ? 'Network only' : 'XDR only', by: r.by, flags: r.flags.map(f => FLAG[f][0]).join('; '),
      device: r.device?.name, ip: r.device?.ip, mac: r.device?.mac, role: r.device?.role, vendor: r.device?.vendor, endpoint: r.device ? (r.endpoint ? 'yes' : 'no') : '',
      agent: r.agent?.name, os: r.agent?.os, site: r.agent?.site, online: r.agent ? (r.agent.active ? 'yes' : 'no') : '', lastActive: r.agent?.lastActive, agentIps: r.agent?.ips.join(' ') })));

  const tiles: [string, number | undefined, string, () => void, string?][] = d ? [
    ['On both', d.matched, `${fmtN(d.agentsMatched)} of ${fmtN(d.agents)} agents seen on the network`, pick('matched')],
    ['Network only: PCs / servers', d.ndrOnlyEndpoints, 'Endpoint role but no agent: blind spots', pick('ndr', true), d.ndrOnlyEndpoints ? 'text-high' : ''],
    ['Network only: all', d.ndrOnly, `of ${fmtN(d.devices)} devices active (printers, phones, gear too)`, pick('ndr', false)],
    ['XDR only', d.s1Only, 'Agent not seen by RevealX (remote or another segment)', pick('s1')],
    ['Agent silent', d.silent, `On the network, no check-in for ${label}`, pick('issues'), d.silent ? 'text-critical-text' : ''],
    ['Threats on both', d.threats, 'Infected or active threats, also on the network', pick('issues'), d.threats ? 'text-critical-text' : ''],
  ] : [];

  return <>
    {d && <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
      {tiles.map(([l, n, sub, on, cls]) => <button key={l} type="button" onClick={on} className="rounded-lg border border-border/70 bg-panel px-4 py-3 text-left hover:border-border-strong">
        <div className="text-2xs font-semibold uppercase tracking-wider text-muted">{l}</div>
        <div className={cn('mt-1 text-[26px] font-semibold leading-tight tabular-nums', cls)}>{fmtN(n)}</div>
        <div className="text-2xs text-muted">{sub}</div></button>)}
    </div>}
    <Card className="pb-2">
      <Toolbar>
        <Select value={view} onChange={v => setView(v as View)} label="List" options={[['issues', `Needs a look${d ? ` (${fmtN(d.rows.filter(isIssue).length)})` : ''}`], ['matched', 'On both'], ['ndr', 'Network only'], ['s1', 'XDR only']]} />
        {view === 'ndr' && <label className="flex items-center gap-2 text-xs text-fg-2"><input type="checkbox" className="size-3.5 accent-primary" checked={endpointsOnly} onChange={e => setEndpointsOnly(e.target.checked)} />PCs and servers only</label>}
        <Input value={text} onChange={e => setText(e.target.value)} placeholder="Name, IP or MAC" aria-label="Search" className="w-60" />
        <Select value={days} onChange={setDays} label="Period" options={[['1', 'Active last 24 hours'], ['7', 'Active last 7 days'], ['30', 'Active last 30 days']]} />
        <Button variant="ghost" disabled={busy || q.isFetching} onClick={refresh}><RefreshCw className={cn((busy || q.isFetching) && 'animate-spin')} />Refresh</Button>
        <Button onClick={csv} disabled={!rows.length}><Download />CSV</Button>
      </Toolbar>
      {d && <Meta>{rows.length ? `${fmtN(page * PAGE + 1)}-${fmtN(page * PAGE + shown.length)} of ${fmtN(rows.length)}` : '0 rows'}{d.capped ? ' · first 10,000 RevealX devices only' : ''} · data {timeAgo(d.at)}
        {d.ipOnly + d.dnsOnly ? ` · ${fmtN(d.ipOnly + d.dnsOnly)} IP / DNS-only matches (low confidence)` : ''}</Meta>}
      {q.error && !d ? <ErrorNote error={q.error} /> : !d ? <Loading text="Reading every RevealX device and SentinelOne agent (first load: up to a minute)…" /> : <>
        <Table head={['Network device (RevealX)', 'IP / MAC', 'Matched by', 'S1 endpoint', 'Agent', 'Flags']}
          empty={!shown.length && (view === 'issues' ? 'Nothing to look at: every matched device and agent agree.' : 'No rows match.')}>
          {shown.map((r, i) => <tr key={`${r.device?.id ?? ''}:${r.agent?.id ?? ''}:${i}`} className={cn(r.device && ROW)} onClick={() => r.device && openDevice(r.device.id)}>
            <td>{r.device ? <><span>{r.device.name}</span>{r.device.critical && <span className="ml-1.5 text-2xs text-critical-text">critical</span>}<Sub>{[r.device.role || 'No role', r.device.vendor].filter(Boolean).join(' · ')}</Sub></> : <span className="text-muted">Not seen by RevealX</span>}</td>
            <td className="font-mono text-xs text-fg-2">{r.device ? <>{r.device.ip}<div className="text-muted">{r.device.mac}</div></> : (r.agent?.ips ?? []).join(', ')}</td>
            <td className="text-fg-2">{r.by ?? '-'}{r.shared ? <Sub>{r.shared} devices → 1 agent</Sub> : null}</td>
            <td>{r.agent ? <>{r.agent.name}<Sub>{[r.agent.os, r.agent.site].filter(Boolean).join(' · ')}</Sub></> : <span className="text-muted">No S1 agent</span>}</td>
            <td className="whitespace-nowrap text-fg-2">{r.agent ? <span title={fmtDate(r.agent.lastActive)}>{r.agent.active ? 'Online' : 'Offline'} · {timeAgo(r.agent.lastActive)}</span> : '-'}{r.agent?.version && <Sub>{r.agent.version}</Sub>}</td>
            <td><div className="flex flex-wrap gap-1">{r.flags.map(f => <Pill key={f} tone={FLAG[f][1]} title={FLAG[f][2]}>{FLAG[f][0]}</Pill>)}</div></td>
          </tr>)}
        </Table>
        <div className="flex justify-end gap-2 px-4 pt-2">
          <Button disabled={!page} onClick={() => setPage(page - 1)}>Previous</Button>
          <Button disabled={(page + 1) * PAGE >= rows.length} onClick={() => setPage(page + 1)}>Next</Button>
        </div>
      </>}
    </Card>
  </>;
}
