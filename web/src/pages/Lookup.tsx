// IOC Lookup page: search, verdict, per-source results, indicators, threat details, raw evidence, notes.
// #/lookup/<ioc> runs a lookup; #/lookup/id/<lookup id> shows one from this browser's history.
import * as React from 'react';
import {
  Search, X, Bug, AlertTriangle, CheckCircle2, HelpCircle, IdCard, Clock, Database, FileText, Copy, StickyNote, RefreshCw, History as HistoryIcon,
  Globe, File, Lightbulb, Link2, Zap, ExternalLink, ChevronRight, ShieldAlert,
} from 'lucide-react';
import { postJson, friendly } from '@/lib/api';
import { fmtDate, fmtBytes, timeAgo } from '@/lib/format';
import { copyText } from '@/lib/toast';
import { cn } from '@/lib/utils';
import { createStore } from '@/lib/store';
import {
  classifyIoc, normalizeIoc, analyze, summaryText, History, nextLookupId, uniqi, TYPE_LABEL, SOURCE_ABBR, SOURCE_STATUS_LABEL,
  type EnrichResponse, type HistoryEntry, type IntelResult, type SourceResult, type Analysis,
} from '@/lib/intel';
import { openReportFor } from '@/lib/report';
import type { PageProps } from '@/lib/route';
import { Card, CardTitle, Button, LinkButton, Input, Textarea, Pill, Tag, TEXT, VerdictBadge, VERDICT_TONE, CopyButton, Table, Loading, type Tone } from '@/components/ui';
import { useQueueNote } from '@/components/Drawers';

type Tab = 'analysis' | 'sources' | 'iocs' | 'evidence' | 'notes';
type View = { kind: 'empty' } | { kind: 'loading'; ioc: string; type: string } | { kind: 'error'; msg: string } | { kind: 'entry'; entry: HistoryEntry };
// The shown lookup survives page changes.
const state = createStore<{ input: string; view: View; tab: Tab; busy: boolean }>({ input: '', view: { kind: 'empty' }, tab: 'analysis', busy: false });

const VERDICT_ICON: Record<string, React.ComponentType<{ className?: string }>> = { Malicious: Bug, Suspicious: AlertTriangle, 'No detections': CheckCircle2 };
const SOURCE_TONE: Record<string, Tone> = { malicious: 'bad', suspicious: 'warn', clean: 'good', not_found: 'neutral', info: 'low', error: 'bad', skipped: 'neutral' };
const tone = (label: string): Tone => VERDICT_TONE[label] ?? 'neutral';
const RING: Record<string, string> = { bad: 'stroke-critical', warn: 'stroke-medium', good: 'stroke-healthy', neutral: 'stroke-muted' };
const BORDER: Record<string, string> = { bad: 'border-l-critical', warn: 'border-l-medium', good: 'border-l-healthy', neutral: 'border-l-border-strong' };

async function runLookup(raw: string, fresh = false) {
  const v = normalizeIoc(raw || '');
  if (!v) return;
  const type = classifyIoc(v);
  if (!type) return state.set({ view: { kind: 'error', msg: `"${v}" is not a SHA-256 / SHA-1 / MD5 hash, IP address or domain.` } });
  state.set({ input: v, view: { kind: 'loading', ioc: v, type }, busy: true });
  try {
    const data = await postJson<EnrichResponse>('/api/enrich', { iocs: [v], fresh });
    if (!data.results.length) return state.set({ view: { kind: 'error', msg: data.rejected[0]?.reason || 'The server refused this indicator.' } });
    const result = data.results[0];
    const a = analyze(result);
    const entry: HistoryEntry = {
      id: nextLookupId(), ioc: result.ioc, type: result.type, checkedAt: new Date().toISOString(), label: result.verdict.label, confidence: a.confidence, level: a.level,
      family: a.families[0] || '', flagged: result.verdict.flagged, checked: result.verdict.checked, note: '', result,
    };
    History.add(entry);
    state.set({ view: { kind: 'entry', entry }, tab: 'analysis' });
    history.replaceState(null, '', `#/lookup/id/${encodeURIComponent(entry.id)}`);
  } catch (e) {
    state.set({ view: { kind: 'error', msg: friendly(e) } });
  } finally {
    state.set({ busy: false });
  }
}

const KVGrid = ({ rows }: { rows: [string, unknown, boolean?][] }) => {
  const r = rows.filter(([, v]) => v !== undefined && v !== null && v !== '');
  if (!r.length) return <p className="px-4 pb-4 pt-2 text-xs text-muted">No details available from the sources.</p>;
  return (
    <dl className="grid gap-x-6 gap-y-2 px-4 pb-4 pt-3 sm:grid-cols-2">
      {r.map(([k, v, mono]) => <div key={k} className="min-w-0"><dt className="text-2xs text-muted">{k}</dt><dd className={cn('break-all text-[13px]', mono && 'font-mono text-xs')}>{String(v)}{mono && <CopyButton value={String(v)} />}</dd></div>)}
    </dl>
  );
};
const Chips = ({ items, cls }: { items: string[]; cls?: string }) => items.length
  ? <div className="flex flex-wrap gap-1.5">{items.map(x => <Tag key={x} className={cls}>{x}</Tag>)}</div> : <p className="text-xs text-muted">None reported</p>;

function sourcePill(s: SourceResult) {
  if (['malicious', 'suspicious', 'clean'].includes(s.status)) return <Pill tone="info">Found</Pill>;
  if (s.status === 'info') return <Pill tone="low">Partial</Pill>;
  if (s.status === 'error') return <Pill tone="bad">Error</Pill>;
  if (s.status === 'skipped') return <Pill>Off</Pill>;
  return <Pill>Not found</Pill>;
}
function SourceHead({ s }: { s: SourceResult }) {
  const m = s.meta || {};
  return <span><span className={cn('font-semibold', TEXT[SOURCE_TONE[s.status] ?? 'neutral'])}>{SOURCE_STATUS_LABEL[s.status] || s.status}</span>
    {s.id === 'virustotal' && m.total ? <span className="text-muted"> ({m.malicious}/{m.total} engines)</span> : null}
    {s.id === 'abuseipdb' && s.meta ? <span className="text-muted"> ({m.abuseScore}% confidence)</span> : null}</span>;
}
function sourceSub(s: SourceResult) {
  const m = s.meta || {};
  if (s.id === 'virustotal' && m.detectedAs?.length) return `Detected as: ${m.detectedAs.slice(0, 2).join(', ')}`;
  if ((s.id === 'malwarebazaar' || s.id === 'threatfox') && m.families?.length) return `Family: ${m.families.join(', ')}${m.tags?.length ? ` · Tags: ${m.tags.slice(0, 4).join(', ')}` : ''}`;
  if (s.id === 'otx' && m.pulseCount) return `${m.pulseCount} pulse(s)${m.tags?.length ? ` · Tags: ${m.tags.slice(0, 4).join(', ')}` : ''}`;
  return s.summary || '';
}
export const SourceLogo = ({ id }: { id: string }) =>
  <span className="grid h-7 w-9 shrink-0 place-items-center rounded border border-border bg-surface font-mono text-2xs font-bold text-fg-2">{SOURCE_ABBR[id] || '?'}</span>;

function SourceRow({ s }: { s: SourceResult }) {
  const body = <>
    <SourceLogo id={s.id} />
    <div className="flex min-w-0 items-center gap-2 text-[13px] font-medium">{s.source} {sourcePill(s)}</div>
    <div className="min-w-0"><div className="text-[13px]"><SourceHead s={s} /></div><div className="truncate text-2xs text-muted">{sourceSub(s)}</div></div>
    <div className="whitespace-nowrap text-right text-2xs text-muted">{s.checkedAt ? <>{fmtDate(s.checkedAt)}<br />{s.cached ? <span title="Served from the local cache">Cached</span> : 'API'}</> : ''}</div>
    {s.link ? <ChevronRight className="size-4 text-muted" /> : <span />}</>;
  const cls = 'grid grid-cols-[36px_minmax(120px,190px)_minmax(0,1fr)_auto_16px] items-center gap-3 px-4 py-2.5';
  return s.link ? <a href={s.link} target="_blank" rel="noopener" title={`Open in ${s.source}`} className={cn(cls, 'hover:bg-elevated/50')}>{body}</a> : <div className={cls}>{body}</div>;
}

function AnalysisTab({ r, a }: { r: IntelResult; a: Analysis }) {
  const isFile = !['ip', 'domain'].includes(r.type);
  return (
    <div className="space-y-4">
      <Card className="pb-1">
        <CardTitle icon={Database} title="Source Results" sub={`Results from ${r.sources.length} threat intelligence sources. Click a row to open it.`} />
        <div className="mt-3 divide-y divide-border/50 border-t border-border/60">{r.sources.map(s => <SourceRow key={s.id} s={s} />)}</div>
      </Card>
      {isFile ? <Card><CardTitle icon={File} title="File Information" /><KVGrid rows={[
        ['File name', a.file.name], ['MD5', a.hashes.md5, true], ['File size', fmtBytes(a.file.size)], ['SHA-1', a.hashes.sha1, true], ['File type', a.file.type], ['SHA-256', a.hashes.sha256, true],
        ['First seen', a.file.firstSeen], ['Last analysed', a.file.lastSeen],
        ['Digital signature', a.file.signed === undefined ? '' : a.file.signed ? `Signed${a.file.signers ? ': ' + a.file.signers.split(';')[0] : ''}` : 'Not signed'], ['Delivery method', a.file.delivery]]} /></Card>
        : <Card><CardTitle icon={Globe} title="Network Information" /><KVGrid rows={[
          [r.type === 'ip' ? 'IP address' : 'Domain', r.ioc, true], ['Country', a.net.country], ['AS owner', a.net.asOwner], ['ASN', a.net.asn ? 'AS' + a.net.asn : ''],
          ['Network', a.net.network], ['ISP', a.net.isp], ['Usage type', a.net.usage],
          ['Abuse score', a.net.abuseScore !== undefined ? `${a.net.abuseScore}% (${a.net.reports} reports, 90 days)` : ''], ['Tor exit node', a.net.isTor === undefined ? '' : a.net.isTor ? 'Yes' : 'No'],
          ['Registrar', a.net.registrar], ['Created', a.net.created], ['Categories', a.net.categories.join(', ')]]} /></Card>}
      <Card>
        <CardTitle icon={Lightbulb} title="Threat Details & Intelligence" />
        <div className="grid gap-5 px-4 pb-4 pt-3 md:grid-cols-3">
          <div><h4 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-muted">Related Malware</h4><Chips items={a.families} cls="border-critical/40 text-critical-text" />
            {(a.categories.length > 0 || a.threatTypes.length > 0) && <p className="mt-2 text-2xs text-muted">{[...a.categories, ...a.threatTypes].join(', ')}</p>}</div>
          <div><h4 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-muted">TTPs (MITRE ATT&CK)</h4>
            {a.ttps.length ? <><div className="flex flex-wrap gap-1.5">{a.ttps.slice(0, 10).map(t => <a key={t.id} href={`https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/`} target="_blank" rel="noopener" title={t.name}
              className="rounded border border-border bg-surface px-1.5 py-px font-mono text-2xs text-fg-2 hover:border-primary">{t.id}</a>)}</div>
              <p className="mt-2 text-2xs text-muted">{a.ttps.slice(0, 4).map(t => t.name).filter(Boolean).join(', ')}</p></> : <p className="text-xs text-muted">None reported</p>}</div>
          <div><h4 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-muted">Campaigns & Actors</h4>
            {a.actors.length > 0 && <Chips items={a.actors} />}
            {a.pulses.length ? <ul className="mt-2 space-y-1 text-xs">{a.pulses.slice(0, 4).map(p => <li key={p.id}><a className="text-primary-text hover:underline" href={`https://otx.alienvault.com/pulse/${encodeURIComponent(p.id)}`} target="_blank" rel="noopener">{p.name}</a></li>)}</ul>
              : !a.actors.length && <p className="text-xs text-muted">None reported</p>}</div>
        </div>
      </Card>
    </div>
  );
}

function SourcesTab({ r }: { r: IntelResult }) {
  return <div className="space-y-3">{r.sources.map(s => (
    <Card key={s.id} className="pb-3">
      <div className="flex items-center gap-2.5 px-4 pt-3.5"><SourceLogo id={s.id} /><h3 className="text-[13px] font-semibold">{s.source}</h3>{sourcePill(s)}
        {s.link && <LinkButton variant="ghost" className="ml-auto" href={s.link} target="_blank" rel="noopener">Open<ExternalLink /></LinkButton>}</div>
      <p className="px-4 pt-2 text-[13px]"><SourceHead s={s} /></p>{s.summary && <p className="px-4 pt-1 text-xs text-muted">{s.summary}</p>}
      {s.details?.length ? <dl className="mx-4 mt-2 grid grid-cols-[minmax(120px,26%)_minmax(0,1fr)] gap-x-4 gap-y-1 border-t border-border/50 pt-2 text-xs">
        {s.details.map(([k, v], i) => <React.Fragment key={i}><dt className="text-muted">{k}</dt><dd className="break-words">{v}</dd></React.Fragment>)}</dl> : null}
      {s.checkedAt && <p className="px-4 pt-2 text-2xs text-muted">Checked {fmtDate(s.checkedAt)}</p>}
    </Card>))}</div>;
}

function IocsTab({ r, a }: { r: IntelResult; a: Analysis }) {
  const hashes = Object.entries(a.hashes).filter(([, v]) => v).map(([k, v]) => `${k.toUpperCase()}: ${v}`);
  const group = (title: string, items: string[]) => (
    <tr key={title}><td className="w-40 whitespace-nowrap text-muted">{title}</td><td>{items.length ? items.map(x => <div key={x} className="break-all font-mono text-xs">{x}<CopyButton value={x} /></div>) : <span className="text-muted">-</span>}</td></tr>);
  return (
    <div className="space-y-4">
      <Card className="pb-3">
        <CardTitle icon={Link2} title="IOCs & Indicators" right={hashes.length ? <Button onClick={() => copyText(hashes.join('\n'))}><Copy />Copy all hashes</Button> : undefined} />
        <Table head={['Kind', 'Values']}>
          {group('Hashes', Object.values(a.hashes).filter(Boolean))}
          {!['ip', 'domain'].includes(r.type) && group('File names', uniqi([a.file.name, ...a.file.names]))}
          {group('Domains', a.domains)}{group('IP addresses', a.ips)}{group('URLs', a.urls)}
        </Table>
      </Card>
      <Card className="pb-4"><CardTitle icon={Zap} title="Tags" /><div className="px-4 pt-3"><Chips items={a.tags} /></div></Card>
    </div>
  );
}

function EvidenceTab({ r }: { r: IntelResult }) {
  const json = JSON.stringify(r, null, 2);
  return (
    <Card className="pb-4">
      <CardTitle icon={File} title="Raw evidence" sub="Normalised responses from each source, as returned by the local server." right={<Button variant="ghost" onClick={() => copyText(json)}><Copy />Copy JSON</Button>} />
      <pre className="mx-4 mt-3 max-h-[560px] overflow-auto rounded border border-border/70 bg-bg p-3 font-mono text-[11.5px] leading-5 text-fg-2">{json}</pre>
    </Card>
  );
}

function NotesTab({ entry }: { entry: HistoryEntry }) {
  const [note, setNote] = React.useState(entry.note || '');
  return (
    <Card className="pb-4">
      <CardTitle icon={StickyNote} title="Analyst notes" sub="Saved with this lookup in your history." />
      <div className="px-4 pt-3"><Textarea id="lookupNote" rows={8} value={note} placeholder="Findings, context, ticket numbers..."
        onChange={e => { setNote(e.target.value); History.update(entry.id, { note: e.target.value }); }} /></div>
    </Card>
  );
}

function Side({ entry, r, a }: { entry: HistoryEntry; r: IntelResult; a: Analysis }) {
  const t = tone(r.verdict.label);
  const c = a.counts;
  const total = c.malicious + c.suspicious + c.benign;
  const hashNames = Object.entries(a.hashes).filter(([, x]) => x).map(([k]) => k.toUpperCase().replace('SHA', 'SHA-'));
  const kiRow = (label: string, items: string[]) => (
    <div key={label} className="flex items-center gap-2 border-t border-border/50 px-4 py-2 first:border-t-0">
      <div className="min-w-0 flex-1"><div className="text-2xs text-muted">{label}</div><div className="truncate text-[13px]">{items.length ? (items.length > 2 ? `${items.slice(0, 2).join(', ')} +${items.length - 2}` : items.join(', ')) : '-'}</div></div>
      {items.length > 0 && <CopyButton value={items.join('\n')} title={`Copy ${label.toLowerCase()}`} />}</div>);
  const count = (dot: string, label: string, n: number) => <li className="flex justify-between"><span className="flex items-center gap-2"><span className={cn('size-2 rounded-full', dot)} />{label}</span><span className="text-fg-2">{n} source{n === 1 ? '' : 's'}</span></li>;
  return (
    <div className="space-y-4">
      <Card className="pb-4">
        <CardTitle icon={ShieldAlert} title="Verdict & Risk" />
        <div className={cn('mx-4 mt-3 rounded border px-3 py-2.5', t === 'bad' ? 'border-critical/40 bg-critical/10' : t === 'warn' ? 'border-medium/40 bg-medium/10' : t === 'good' ? 'border-healthy/40 bg-healthy/10' : 'border-border bg-surface')}>
          <div className={cn('text-[17px] font-bold tracking-wide', TEXT[t])}>{r.verdict.label.toUpperCase()}</div>
          <div className="text-xs text-fg-2">{a.level} confidence{a.confidence ? ` (${a.confidence}%)` : ''}</div>
        </div>
        <div className="mx-4 mt-3 flex h-2 overflow-hidden rounded bg-elevated">
          {total > 0 && <><span className="bg-healthy" style={{ flex: c.benign }} /><span className="bg-medium" style={{ flex: c.suspicious }} /><span className="bg-critical" style={{ flex: c.malicious }} /></>}</div>
        <div className="mx-4 mt-1 flex justify-between text-2xs"><span className="text-healthy">Benign</span><span className="text-medium">Suspicious</span><span className="text-critical-text">Malicious</span></div>
        <ul className="mx-4 mt-3 space-y-1.5 text-xs">
          {count('bg-critical', 'Malicious', c.malicious)}{count('bg-medium', 'Suspicious', c.suspicious)}{count('bg-healthy', 'Benign', c.benign)}{count('bg-muted', 'Inconclusive', c.inconclusive)}
          {c.unavailable > 0 && count('bg-border-strong', 'Unavailable', c.unavailable)}
        </ul>
      </Card>
      <Card className="pb-1">
        <CardTitle icon={Link2} title="Key Indicators" />
        <div className="mt-2">
          <div className="flex items-center gap-2 px-4 py-2"><div className="min-w-0 flex-1"><div className="text-2xs text-muted">Hashes</div><div className="text-[13px]">{hashNames.join(', ') || '-'}</div></div>
            {hashNames.length > 0 && <CopyButton value={Object.values(a.hashes).filter(Boolean).join('\n')} title="Copy hashes" />}</div>
          {kiRow('Domains', a.domains)}{kiRow('IPs', a.ips)}{kiRow('URLs', a.urls)}
        </div>
      </Card>
      <Card className="pb-4">
        <CardTitle icon={Zap} title="Actions" />
        <div className="grid gap-2 px-4 pt-3">
          <Button variant="default" size="default" onClick={() => openReportFor(r)}><FileText />Generate Report</Button>
          <Button size="default" onClick={() => copyText(summaryText(r, a), 'Summary copied')}><Copy />Copy Summary</Button>
          <Button size="default" onClick={() => { state.set({ tab: 'notes' }); setTimeout(() => document.getElementById('lookupNote')?.focus(), 0); }}><StickyNote />Add Note</Button>
          <Button size="default" onClick={() => runLookup(r.ioc, true)}><RefreshCw />Re-check (skip cache)</Button>
        </div>
        <p className="flex items-center gap-1.5 px-4 pt-3 text-2xs text-muted"><HistoryIcon className="size-3.5" />Saved to history as {entry.id}</p>
      </Card>
    </div>
  );
}

function Result({ entry, tab }: { entry: HistoryEntry; tab: Tab }) {
  const r = entry.result;
  const a = analyze(r);
  const t = tone(r.verdict.label);
  const Icon = VERDICT_ICON[r.verdict.label] ?? HelpCircle;
  const subtitle = ['ip', 'domain'].includes(r.type) ? [TYPE_LABEL[r.type], a.net.country, a.net.asOwner || a.net.isp].filter(Boolean).join(' • ') : `${TYPE_LABEL[r.type]} • ${r.ioc.length} characters`;
  const C = 2 * Math.PI * 26;
  const TABS: [Tab, string][] = [['analysis', 'Analysis'], ['sources', 'Source Results'], ['iocs', 'IOCs & Indicators'], ['evidence', 'Evidence'], ['notes', 'Notes']];
  const stat = (Ic: React.ComponentType<{ className?: string }>, label: string, v: React.ReactNode) =>
    <Card className="flex items-center gap-3 px-4 py-3"><span className="grid size-9 place-items-center rounded bg-elevated text-fg-2"><Ic className="size-4" /></span><div className="min-w-0"><div className="text-2xs text-muted">{label}</div><div className="truncate text-[13px] font-semibold">{v}</div></div></Card>;
  return (
    <div className="space-y-4">
      <div className="grid gap-3 md:grid-cols-3">
        {stat(IdCard, 'Lookup ID', <>{entry.id}<CopyButton value={entry.id} /></>)}
        {stat(Clock, 'Checked At', fmtDate(entry.checkedAt))}
        {stat(Database, 'Total Sources', `${a.responded} / ${r.sources.length}`)}
      </div>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-4">
          <Card className={cn('flex flex-wrap items-center gap-4 border-l-4 px-4 py-4', BORDER[t])}>
            <span className={cn('grid size-11 place-items-center rounded-full bg-elevated', TEXT[t])}><Icon className="size-5" /></span>
            <div className="min-w-0 flex-1">
              <div className="break-all font-mono text-[15px] font-semibold">{r.ioc}<CopyButton value={r.ioc} /></div>
              <div className="text-xs text-muted">{subtitle}</div>
              <div className="mt-1.5 flex flex-wrap gap-1.5"><VerdictBadge label={r.verdict.label} />{a.knownMalware && <Tag>Known malware</Tag>}{a.families.slice(0, 2).map(f => <Tag key={f}>{f}</Tag>)}</div>
            </div>
            <div className="text-right"><div className="text-2xs text-muted">Overall Verdict</div><div className={cn('text-[17px] font-bold', TEXT[t])}>{r.verdict.label.toUpperCase()}</div><div className="text-2xs text-fg-2">{a.level} Confidence</div></div>
            <div className="relative size-16" title="Agreement between sources that returned an opinion">
              <svg viewBox="0 0 64 64" className="size-16"><circle cx="32" cy="32" r="26" className="fill-none stroke-elevated" strokeWidth="6" />
                <circle cx="32" cy="32" r="26" className={cn('fill-none', RING[t])} strokeWidth="6" strokeLinecap="round" strokeDasharray={C.toFixed(1)} strokeDashoffset={(C * (1 - a.confidence / 100)).toFixed(1)} transform="rotate(-90 32 32)" /></svg>
              <span className="absolute inset-0 grid place-items-center text-xs font-semibold">{a.confidence ? `${a.confidence}%` : '-'}</span>
            </div>
          </Card>
          <div className="flex gap-1 border-b border-border/60" role="tablist">
            {TABS.map(([id, label]) => <button key={id} type="button" role="tab" aria-selected={tab === id} onClick={() => state.set({ tab: id })}
              className={cn('-mb-px border-b-2 px-3 py-2 text-[13px]', tab === id ? 'border-primary font-semibold text-fg' : 'border-transparent text-fg-2 hover:text-fg')}>{label}</button>)}
          </div>
          {tab === 'analysis' && <AnalysisTab r={r} a={a} />}
          {tab === 'sources' && <SourcesTab r={r} />}
          {tab === 'iocs' && <IocsTab r={r} a={a} />}
          {tab === 'evidence' && <EvidenceTab r={r} />}
          {tab === 'notes' && <NotesTab key={entry.id} entry={entry} />}
        </div>
        <Side entry={entry} r={r} a={a} />
      </div>
    </div>
  );
}

function EmptyState() {
  const recent = History.use().slice(0, 5);
  return (
    <Card className="flex flex-col items-center px-6 py-10 text-center">
      <Search className="size-8 text-muted" />
      <h3 className="mt-3 text-[15px] font-semibold">Look up an indicator</h3>
      <p className="mt-1 max-w-lg text-xs text-fg-2">Paste a file hash, IP address or domain above. Defanged values like <span className="font-mono">1.2.3[.]4</span> and full URLs work too.</p>
      <div className="mt-3 flex gap-2">
        <Button onClick={() => runLookup('275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f')}>EICAR test file</Button>
        <Button onClick={() => runLookup('185.220.101.4')}>Tor exit node IP</Button>
      </div>
      {recent.length > 0 && <div className="mt-6 w-full max-w-xl text-left">
        <h4 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-muted">Recent lookups</h4>
        <div className="divide-y divide-border/50 rounded border border-border/60">{recent.map(e => (
          <a key={e.id} href={`#/lookup/id/${encodeURIComponent(e.id)}`} className="flex items-center gap-3 px-3 py-2 hover:bg-elevated/50">
            <VerdictBadge label={e.label} /><span className="min-w-0 flex-1 truncate font-mono text-xs">{e.ioc}</span><span className="text-2xs text-muted">{timeAgo(e.checkedAt)}</span></a>))}</div>
      </div>}
    </Card>
  );
}

export function Lookup({ route }: PageProps) {
  const s = state.use();
  const input = React.useRef<HTMLInputElement>(null);
  const note = useQueueNote(s.busy);
  React.useEffect(() => {
    const arg = route.arg;
    if (arg.startsWith('id/')) {
      const id = arg.slice(3);
      const cur = state.get().view;
      if (cur.kind === 'entry' && cur.entry.id === id) return;
      const entry = History.find(id);
      if (entry) state.set({ input: entry.ioc, view: { kind: 'entry', entry }, tab: 'analysis' });
      else state.set({ view: { kind: 'error', msg: `Lookup ${id} is not in this browser's history.` } });
      return;
    }
    if (arg) { state.set({ input: arg }); runLookup(arg); return; }
    input.current?.focus();
  }, [route.key]); // eslint-disable-line react-hooks/exhaustive-deps

  const raw = s.input.trim();
  const type = raw ? classifyIoc(normalizeIoc(raw)) : null;
  const v = s.view;
  return (
    <>
      <Card className="p-3">
        <form className="flex flex-wrap items-center gap-2" onSubmit={e => { e.preventDefault(); runLookup(s.input); }}>
          <div className="relative min-w-[240px] flex-1"><Search className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
            <Input ref={input} value={s.input} onChange={e => state.set({ input: e.target.value })} placeholder="Enter an IP address, domain or hash (SHA-256 / SHA-1 / MD5)" autoComplete="off" spellCheck={false} className="pl-8 pr-8" aria-label="Indicator" />
            {s.input && <button type="button" title="Clear" aria-label="Clear" onClick={() => { state.set({ input: '' }); input.current?.focus(); }} className="absolute right-1.5 top-1.5 rounded p-0.5 text-muted hover:text-fg"><X className="size-4" /></button>}</div>
          <Pill tone={!raw ? 'neutral' : type ? 'info' : 'warn'} title="Detected indicator type">{!raw ? 'Auto-detect' : type ? TYPE_LABEL[type] : 'Unrecognised'}</Pill>
          <Button type="submit" variant="default" size="default" disabled={s.busy}><Search />Lookup</Button>
        </form>
        <p className="mt-2 text-2xs text-muted">Supports IPv4/IPv6, domains, SHA-256, SHA-1 and MD5. Defanged values and URLs are cleaned automatically. Example:{' '}
          <button type="button" className="text-primary-text hover:underline" onClick={() => state.set({ input: '185.220.101.4' })}>185.220.101.4</button></p>
      </Card>
      {v.kind === 'empty' && <EmptyState />}
      {v.kind === 'loading' && <Card className="flex flex-col items-center px-6 py-10 text-center">
        <Loading text={`Checking ${TYPE_LABEL[v.type] || 'indicator'}…`} className="justify-center" />
        <p className="font-mono text-xs">{v.ioc}</p><p className="mt-1 text-2xs text-muted">Querying threat intelligence sources…</p>{note && <p className="mt-1 text-xs text-medium">{note}</p>}</Card>}
      {v.kind === 'error' && <Card className="flex flex-col items-center px-6 py-10 text-center">
        <AlertTriangle className="size-8 text-critical-text" /><h3 className="mt-3 text-[15px] font-semibold">Lookup not possible</h3><p className="mt-1 text-xs text-fg-2">{v.msg}</p></Card>}
      {v.kind === 'entry' && <Result entry={v.entry} tab={s.tab} />}
    </>
  );
}
