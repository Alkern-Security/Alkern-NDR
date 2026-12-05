// Detection and device drawers, opened from any page (dashboard, lists, global search, related rows) through DrawerContext.
// The device drawer lists its detections; a click opens the detection drawer on top of it.
import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { ExternalLink, FileText, Monitor, Search, ShieldAlert, Zap, RefreshCw } from 'lucide-react';
import { getJson, postJson } from '@/lib/api';
import { fmtDate, fmtN, timeAgo, duration, when } from '@/lib/format';
import { toast } from '@/lib/toast';
import { cn } from '@/lib/utils';
import { classifyIoc, type EnrichResponse, type IntelResult } from '@/lib/intel';
import { cap1, mitreLink, playbookFor, miniMarkdown, propLabel, propValue, shownProps, type DetectionDetail, type DeviceDetail } from '@/lib/ndr';
import { Sheet, Skeleton, ErrorNote, LinkButton, Button, Pill, Tag, RiskBadge, StatusBadge, VerdictBadge, RoleBadge, PartList, CopyButton, KV, Table, ROW, Sub } from '@/components/ui';

type Ctx = { openDetection: (id: number) => void; openDevice: (id: number) => void };
export const DrawerContext = React.createContext<Ctx>({ openDetection: () => {}, openDevice: () => {} });
export const useDrawers = () => React.useContext(DrawerContext);

export const detectionQuery = (id: number) => ({ queryKey: ['detection', id], queryFn: () => getJson<DetectionDetail>(`/api/eh/detections/${id}`), staleTime: 5 * 60_000 });

/** Polls the VirusTotal queue while a lookup runs: '' when nothing waits. */
export function useQueueNote(active: boolean) {
  const [note, setNote] = React.useState('');
  React.useEffect(() => {
    if (!active) { setNote(''); return; }
    let stop = false;
    let t: ReturnType<typeof setTimeout>;
    const tick = async () => {
      try {
        const { vt } = await getJson<{ vt?: { queued: number; waitSeconds?: number; perMinute: number } }>('/api/status');
        if (!stop) setNote(vt && vt.queued > 0 ? `VirusTotal queue: ${vt.queued} waiting${vt.waitSeconds ? ` (~${vt.waitSeconds}s, free tier allows ${vt.perMinute}/min)` : ''}` : '');
      } catch { /* ignore */ }
      if (!stop) t = setTimeout(tick, 2000);
    };
    t = setTimeout(tick, 1200);
    return () => { stop = true; clearTimeout(t); };
  }, [active]);
  return note;
}

const Stat = ({ k, v, cls, title }: { k: string; v: React.ReactNode; cls?: string; title?: string }) =>
  <div className="rounded border border-border/60 bg-surface px-3 py-2" title={title}><div className="text-2xs text-muted">{k}</div><div className={cn('mt-0.5 text-[14px] font-semibold text-fg', cls)}>{v}</div></div>;
const Section = ({ title, children }: { title: string; children: React.ReactNode }) =>
  <section className="border-t border-border/60 px-5 py-4"><h4 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-muted">{title}</h4>{children}</section>;
const DrawerLoading = ({ label }: { label: string }) => (
  <div className="space-y-3 p-5"><div className="text-2xs text-muted">{label}</div><Skeleton className="h-8 w-2/3" /><Skeleton className="h-16" /><Skeleton className="h-40" /></div>
);
/** Table without the card's side padding (drawer sections have their own). */
const Flush = ({ children }: { children: React.ReactNode }) => <div className="-mx-5 [&>div]:mt-0 [&_td:first-child]:pl-5 [&_td:last-child]:pr-5 [&_th:first-child]:pl-5 [&_th:last-child]:pr-5">{children}</div>;

// ---------- Detection ----------
function Intel({ d }: { d: DetectionDetail }) {
  const [res, setRes] = React.useState<IntelResult[] | null>(null);
  const [busy, setBusy] = React.useState(false);
  const note = useQueueNote(busy);
  if (!d.iocs.length) return <Section title="Threat intel"><p className="text-xs text-muted">No public IPs or domains in this detection (internal-only activity).</p></Section>;
  const by = Object.fromEntries((res || []).map(r => [r.ioc, r]));
  const run = async () => {
    setBusy(true);
    try { setRes((await postJson<EnrichResponse>('/api/enrich', { iocs: d.iocs, fresh: Boolean(res) })).results); } catch (e) { toast((e as Error).message, 'error'); } finally { setBusy(false); }
  };
  return (
    <Section title={`Threat intel (${d.iocs.length} public indicator${d.iocs.length === 1 ? '' : 's'})`}>
      <Flush><Table head={['Indicator', 'Verdict', 'Sources', '']}>
        {d.iocs.map(i => { const r = by[i]; return (
          <tr key={i}>
            <td className="font-mono text-xs">{i}<CopyButton value={i} /></td>
            <td>{r ? <><VerdictBadge label={r.verdict.label} />{r.verdict.family && <span className="ml-1.5 text-2xs text-muted">{r.verdict.family}</span>}</> : busy ? <span className="loading text-2xs text-muted">Checking…</span> : <span className="text-muted">-</span>}</td>
            <td className="text-xs text-muted">{r ? `${r.verdict.flagged}/${r.verdict.checked} flag it` : ''}</td>
            <td className="text-right"><LinkButton variant="ghost" href={`#/lookup/${encodeURIComponent(i)}`}><Search />Details</LinkButton></td>
          </tr>); })}
      </Table></Flush>
      <div className="mt-3 flex items-center gap-3">
        <Button variant="default" onClick={run} disabled={busy}>{res ? <RefreshCw /> : <Zap />}{busy ? 'Checking…' : res ? 'Re-check' : 'Enrich with threat intel'}</Button>
        {note && <span className="text-xs text-medium">{note}</span>}
      </div>
    </Section>
  );
}

function DetectionBody({ id }: { id: number }) {
  const { openDetection, openDevice } = useDrawers();
  const q = useQuery(detectionQuery(id));
  if (q.isError) return <><div className="px-5 pt-4 text-2xs text-muted">Detection #{id}</div><ErrorNote error={q.error} /></>;
  if (!q.data) return <DrawerLoading label={`Detection #${id}`} />;
  const d = q.data;
  const props = shownProps(d.properties);
  return (
    <div className="min-h-0 flex-1 overflow-y-auto">
      <div className="px-5 pb-4 pr-12 pt-4">
        <div className="text-2xs text-muted">Detection #{d.id} · {d.typeName}</div>
        <h2 className="mt-1 flex items-start gap-2 text-[17px] font-semibold leading-snug"><RiskBadge risk={d.risk} band={d.band} /><span>{d.title}</span></h2>
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          {d.categoryLabels.map(c => <Tag key={c}>{c}</Tag>)}{d.userCreated && <Tag>user created</Tag>}
          <span className="ml-auto flex gap-2">
            <LinkButton variant="default" href={`#/reports/${d.id}`}><FileText />Report</LinkButton>
            <LinkButton href={d.link} target="_blank" rel="noopener"><ExternalLink />RevealX</LinkButton>
          </span>
        </div>
        <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
          <Stat k="Risk score" v={`${d.risk ?? '-'} · ${d.band}`} />
          <Stat k="Status" v={`${d.statusLabel}${d.resolution ? ` (${d.resolution.replace(/_/g, ' ')})` : ''}`} />
          <Stat k="Started" v={timeAgo(d.start)} title={fmtDate(d.start)} />
          <Stat k="Duration" v={duration(d.start, d.end) || '-'} />
        </div>
      </div>
      <Section title="What RevealX saw">
        <div className="break-words text-[13px] leading-relaxed text-fg-2" dangerouslySetInnerHTML={{ __html: miniMarkdown(d.description || 'No description.') }} />
      </Section>
      <Section title="Participants">
        {d.participants.length ? <Flush><Table head={['Role', 'Device / IP', 'IP / MAC', 'Device role', 'Vendor', '']}>
          {d.participants.map((p, i) => (
            <tr key={i}>
              <td><RoleBadge role={p.role} /></td>
              <td className="min-w-[160px] break-words"><b className="font-semibold">{p.name}</b>{p.external && <Tag className="ml-1.5">external</Tag>}{p.critical && <Pill tone="bad" className="ml-1.5">critical</Pill>}
                {p.scanner && <Sub>Known scanner: {p.scanner}</Sub>}</td>
              <td className="font-mono text-xs">{p.ip}{p.mac && <Sub className="font-mono">{p.mac}</Sub>}</td>
              <td className="text-xs">{p.deviceRole || (p.kind === 'ipaddr' ? 'IP address' : '')}</td>
              <td className="text-xs">{p.vendor}</td>
              <td className="whitespace-nowrap text-right">
                {p.deviceId && <Button variant="ghost" onClick={() => openDevice(p.deviceId!)}><Monitor />Device</Button>}
                {p.ip && p.external && classifyIoc(p.ip) === 'ip' && <LinkButton variant="ghost" href={`#/lookup/${encodeURIComponent(p.ip)}`}><Search />Lookup</LinkButton>}
              </td>
            </tr>))}
        </Table></Flush> : <p className="text-xs text-muted">RevealX lists no participants for this detection.</p>}
      </Section>
      <Section title="Triage: what to check">
        <ol className="space-y-1.5">{playbookFor(d).map((s, i) => (
          <li key={i} className="grid grid-cols-[22px_minmax(0,1fr)] gap-2 border-l-2 border-primary/60 pl-2.5 text-[13px] text-fg-2"><span className="font-mono text-xs font-bold text-primary-text">{i + 1}</span>{s}</li>))}</ol>
      </Section>
      {(d.tactics.length > 0 || d.techniques.length > 0) && <Section title="MITRE ATT&CK">
        {[['Tactics', d.tactics], ['Techniques', d.techniques]].map(([label, list]) => (list as typeof d.tactics).length ? (
          <div key={label as string} className="mb-2"><Sub className="mb-1">{label as string}</Sub><div className="flex flex-wrap gap-1.5">
            {(list as typeof d.tactics).map(t => <a key={t.id} href={mitreLink(t)} target="_blank" rel="noopener" title={t.name} className="rounded border border-border bg-surface px-1.5 py-0.5 text-2xs text-fg-2 hover:border-primary hover:text-fg"><span className="font-mono">{t.id}</span> {t.name}</a>)}
          </div></div>) : null)}
      </Section>}
      <Intel key={d.id} d={d} />
      {props.length > 0 && <Section title="Detection properties">
        <KV rows={props.map(([k, v]) => [propLabel(k), propValue(v), { mono: /ip|addr|port|host|domain|uri|url/i.test(k) }])} />
      </Section>}
      <Section title="Timeline & assignment">
        <KV rows={[['Start', fmtDate(d.start)], ['End', d.end ? fmtDate(d.end) : ''], ['Last update', d.updated ? fmtDate(d.updated) : ''], ['Assignee', d.assignee],
          ['Ticket', d.ticketId, { copy: d.ticketId }], ['Detection ID', String(d.id), { copy: String(d.id), mono: true }]]} />
      </Section>
      {d.related.length > 0 && <Section title={`Related detections, last 30 days (${d.related.length}${d.related.length >= 25 ? '+' : ''})`}>
        <Flush><Table head={['Risk', 'Detection', 'Offender → victim', 'Status', 'Start']}>
          {d.related.map(r => (
            <tr key={r.id} className={ROW} onClick={() => openDetection(r.id)}>
              <td><RiskBadge risk={r.risk} band={r.band} /></td><td>{r.title}</td>
              <td className="text-xs"><PartList list={r.offenders} max={1} /> → <PartList list={r.victims} max={1} /></td>
              <td><StatusBadge label={r.statusLabel} /></td>
              <td className="whitespace-nowrap text-xs text-muted" title={fmtDate(r.start)}>{timeAgo(r.start)}</td>
            </tr>))}
        </Table></Flush>
      </Section>}
    </div>
  );
}

// ---------- Device ----------
function DeviceBody({ id }: { id: number }) {
  const { openDetection } = useDrawers();
  const q = useQuery({ queryKey: ['device', id], queryFn: () => getJson<DeviceDetail>(`/api/eh/devices/${id}`), staleTime: 5 * 60_000 });
  if (q.isError) return <><div className="px-5 pt-4 text-2xs text-muted">Device {id}</div><ErrorNote error={q.error} /></>;
  if (!q.data) return <DrawerLoading label={`Device ${id}`} />;
  const d = q.data;
  const open = d.detections.filter(x => x.open).length;
  const high = d.detections.filter(x => (x.risk || 0) >= 80).length;
  return (
    <div className="min-h-0 flex-1 overflow-y-auto">
      <div className="px-5 pb-4 pr-12 pt-4">
        <div className="text-2xs text-muted">{d.role || 'Device'}{d.vendor ? ` · ${d.vendor}` : ''}</div>
        <h2 className="mt-1 flex items-center gap-2 break-all text-[17px] font-semibold"><Monitor className="size-5 shrink-0 text-muted" />{d.name}</h2>
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          {d.critical && <Pill tone="bad">critical</Pill>}{d.watchlist && <Pill tone="warn">on watchlist</Pill>}<Tag>{d.l3 ? 'L3' : 'L2'}</Tag>{d.analysis && <Tag>{d.analysis} analysis</Tag>}
          <span className="ml-auto flex gap-2">
            {d.ip && classifyIoc(d.ip) === 'ip' && <LinkButton href={`#/detections?q=${encodeURIComponent(d.ip)}&days=30&status=`}><ShieldAlert />Detections</LinkButton>}
            <LinkButton href={d.link} target="_blank" rel="noopener"><ExternalLink />RevealX</LinkButton>
          </span>
        </div>
        <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
          <Stat k="Detections (30 d)" v={`${fmtN(d.detections.length)}${d.detections.length >= 50 ? '+' : ''}`} cls={d.detections.length ? 'text-medium' : ''} />
          <Stat k="Open" v={fmtN(open)} />
          <Stat k="High risk" v={fmtN(high)} cls={high ? 'text-critical-text' : ''} />
          <Stat k="Last seen" v={timeAgo(d.lastSeen)} title={fmtDate(d.lastSeen)} />
        </div>
      </div>
      <Section title="Identity">
        <KV rows={[['IPv4', d.ip, { copy: d.ip, mono: true }], ['IPv6', d.ip6 !== d.ip ? d.ip6 : '', { copy: d.ip6, mono: true }], ['MAC address', d.mac, { copy: d.mac, mono: true }],
          ['DNS name', d.dns, { copy: d.dns }], ['DHCP name', d.dhcp], ['NetBIOS name', d.netbios], ['CDP name', d.cdp], ['VLAN', d.vlan === '' ? '' : String(d.vlan)]]} />
      </Section>
      <Section title="Classification">
        <KV rows={[['Role', d.role], ['Vendor', d.vendor], ['Model', d.model], ['Device class', d.deviceClass], ['Cloud instance', d.cloud], ['VPC', d.vpc], ['Subnet', d.subnet], ['Description', d.description]]} />
      </Section>
      <Section title="Activity">
        <KV rows={[['First discovered', when(d.discovered)], ['Last seen', when(d.lastSeen)], ['Device ID', String(d.id), { copy: String(d.id), mono: true }]]} />
      </Section>
      <Section title="Security detections, last 30 days">
        {d.detections.length ? <Flush><Table head={['Risk', 'Detection', 'As', 'Other side', 'Status', 'Start']}>
          {d.detections.map(x => (
            <tr key={x.id} className={ROW} onClick={() => openDetection(x.id)}>
              <td><RiskBadge risk={x.risk} band={x.band} /></td><td>{x.title}</td>
              <td><Pill tone={x.as === 'offender' ? 'bad' : 'warn'}>{cap1(x.as || '-')}</Pill></td>
              <td className="text-xs"><PartList list={(x.as === 'offender' ? x.victims : x.offenders).filter(p => p.deviceId !== d.id)} max={1} /></td>
              <td><StatusBadge label={x.statusLabel} /></td>
              <td className="whitespace-nowrap text-xs text-muted" title={fmtDate(x.start)}>{timeAgo(x.start)}</td>
            </tr>))}
        </Table></Flush> : <p className="text-xs text-muted">No security detections involve this device in the last 30 days.</p>}
      </Section>
    </div>
  );
}

// ---------- Host ----------
/** Clears a drawer's own hash (#/detections/id/<id>, #/devices/<id>) when it closes, so a reload does not reopen it. */
const clearHash = (re: RegExp, to: string) => { if (re.test(location.hash)) history.replaceState(null, '', to); };

export function DrawerHost({ route, children }: { route: string; children: React.ReactNode }) {
  const [det, setDet] = React.useState<number | null>(null);
  const [dev, setDev] = React.useState<number | null>(null);
  // Drawers belong to the page they were opened on (reset during render, so a new page's own "open" effect wins).
  const [prev, setPrev] = React.useState(route);
  if (prev !== route) { setPrev(route); setDet(null); setDev(null); }
  const ctx = React.useMemo<Ctx>(() => ({
    openDetection: id => setDet(id),
    // A device from the detection drawer replaces it (the device drawer lists the detections to go back to).
    openDevice: id => { setDet(null); setDev(id); },
  }), []);
  return (
    <DrawerContext.Provider value={ctx}>
      {children}
      <Sheet open={dev != null} onOpenChange={o => { if (!o) { setDev(null); clearHash(/^#\/devices\/\d+/, '#/devices'); } }} title={`Device ${dev ?? ''}`}>{dev != null && <DeviceBody id={dev} />}</Sheet>
      <Sheet z="z-[60]" open={det != null} onOpenChange={o => { if (!o) { setDet(null); clearHash(/^#\/detections\/id\//, '#/detections'); } }} title={`Detection #${det ?? ''}`}>{det != null && <DetectionBody id={det} />}</Sheet>
    </DrawerContext.Provider>
  );
}
