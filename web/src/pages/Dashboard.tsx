// Dashboard: RevealX security detections at a glance (KPIs, attack chain, per day, risk / status, MITRE, top types and entities).
import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { RefreshCw, Search, ChevronRight, Globe, Monitor, AlertTriangle } from 'lucide-react';
import { getJson } from '@/lib/api';
import { fmtDate, fmtN, timeAgo } from '@/lib/format';
import { cn } from '@/lib/utils';
import { local, useStatus, type Dashboard as Dash, type Entity } from '@/lib/ndr';
import { Card, CardTitle, Button, Select, Input, Loading, ErrorNote, SetupCard, Table, ROW, RiskBadge, PartList, Pill } from '@/components/ui';
import { Bars, DayChart } from '@/components/charts';
import { useDrawers } from '@/components/Drawers';

const PERIODS: ['1' | '7' | '14' | '30', string][] = [['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['14', 'Last 14 days'], ['30', 'Last 30 days']];

function QuickLookup() {
  const [v, setV] = React.useState('');
  return (
    <Card className="p-3">
      <form className="flex gap-2" onSubmit={e => { e.preventDefault(); if (v.trim()) location.hash = `#/lookup/${encodeURIComponent(v.trim())}`; }}>
        <div className="relative flex-1"><Search className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
          <Input value={v} onChange={e => setV(e.target.value)} placeholder="Quick lookup: IP address, domain or hash" autoComplete="off" spellCheck={false} className="pl-8" aria-label="Quick lookup" /></div>
        <Button type="submit" variant="default" size="default"><Search />Lookup</Button>
      </form>
    </Card>
  );
}

function Kpis({ d }: { d: Dash }) {
  const cards: [string, string, string, string, string?][] = [
    ['#/detections', 'Security detections', fmtN(d.total), `last ${d.days === 1 ? '24 hours' : `${d.days} days`}`],
    ['#/detections', 'Open', fmtN(d.open), 'not closed in RevealX', d.open ? 'text-medium' : ''],
    ['#/detections?risk=80', 'High risk open', fmtN(d.highOpen), `risk 80+ (${fmtN(d.high)} in total)`, d.highOpen ? 'text-critical-text' : ''],
    ['#/devices', 'Victim devices', fmtN(d.victims), 'devices targeted'],
    ['#/detections', 'Offenders', fmtN(d.offenders), `${fmtN(d.external)} external IP${d.external === 1 ? '' : 's'}`],
  ];
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
      {cards.map(([href, label, num, sub, cls]) => (
        <a key={label} href={href} className="rounded-lg border border-border/70 bg-panel px-4 py-3 hover:border-border-strong">
          <div className="text-2xs font-semibold uppercase tracking-wider text-muted">{label}</div>
          <div className={cn('mt-1 text-[26px] font-semibold leading-tight tabular-nums', cls)}>{num}</div>
          <div className="text-2xs text-muted">{sub}</div>
        </a>
      ))}
    </div>
  );
}

/** The attack chain left to right; each stage opens the Detections page filtered to it. */
function Chain({ d }: { d: Dash }) {
  const max = Math.max(1, ...d.chain.map(c => c.count));
  return (
    <Card>
      <CardTitle title="Attack chain" sub="Security detections by RevealX attack stage (a detection can sit in more than one)." />
      <div className="grid grid-cols-2 gap-3 p-4 md:grid-cols-3 2xl:grid-cols-6">
        {d.chain.map((c, i) => (
          <a key={c.id} href={`#/detections?category=${encodeURIComponent(c.id)}&days=${d.days}`} title={`${c.name}: ${fmtN(c.count)}`}
            className={cn('relative flex min-w-0 flex-col rounded border px-3.5 py-3 transition-colors hover:border-primary',
              c.count ? 'border-primary/40 bg-primary/10' : 'border-border/60 bg-surface')}
            style={c.count ? { opacity: 0.6 + 0.4 * (c.count / max) } : undefined}>
            <span className={cn('text-[22px] font-bold leading-tight tabular-nums', c.count ? 'text-fg' : 'text-muted')}>{fmtN(c.count)}</span>
            <span className={cn('truncate text-xs', c.count ? 'text-fg-2' : 'text-muted')}>{c.name}</span>
            {i < d.chain.length - 1 && <ChevronRight className="absolute -right-3 top-1/2 z-10 hidden size-3.5 -translate-y-1/2 text-muted 2xl:block" />}
          </a>
        ))}
      </div>
    </Card>
  );
}

function Entities({ title, list, kind }: { title: string; list: Entity[]; kind: string }) {
  return (
    <Card>
      <CardTitle title={title} />
      {list.length ? <ol className="px-2 pb-3 pt-2">{list.map((e, i) => {
        const href = e.id ? `#/devices/${e.id}` : e.external && e.ip ? `#/lookup/${encodeURIComponent(e.ip)}` : undefined;
        const Ic = e.external ? Globe : Monitor;
        return (
          <li key={i}><a href={href} title={e.external ? 'External IP: open IOC lookup' : 'Open device'}
            className={cn('grid grid-cols-[20px_16px_minmax(0,1fr)_auto] items-center gap-2 rounded px-2 py-1.5 text-[13px]', href && 'hover:bg-elevated/70')}>
            <span className="text-right font-mono text-2xs text-muted">{i + 1}</span><Ic className="size-4 text-muted" />
            <span className="truncate">{e.name}{e.ip && !e.name.includes(e.ip) && <span className="ml-1.5 font-mono text-2xs text-muted">{e.ip}</span>}{e.critical && <Pill tone="bad" className="ml-1.5">critical</Pill>}</span>
            <b className="tabular-nums">{fmtN(e.count)}</b></a></li>);
      })}</ol> : <p className="px-4 pb-4 pt-2 text-xs text-muted">No {kind} in this period</p>}
    </Card>
  );
}

function Body({ d }: { d: Dash }) {
  const { openDetection } = useDrawers();
  const filter = (k: string) => (x: { id?: string; name: string }) => `#/detections?${k}=${encodeURIComponent(x.id ?? x.name)}&days=${d.days}`;
  return (
    <div className="space-y-4">
      <Kpis d={d} />
      <Chain d={d} />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <Card>
          <CardTitle title={<a href="#/detections" className="hover:underline">Security detections: {fmtN(d.total)} <span className="font-normal text-muted">· {fmtN(d.open)} open</span></a>}
            sub={<>{d.capped && <span className="text-medium">Showing the newest 4,000 only. </span>}{fmtN(d.ops)} operations (perf) detections not counted{d.tunedOut ? ` · ${fmtN(d.tunedOut)} tuned out` : ''}</>} />
          <div className="px-2 pt-2"><DayChart points={d.trend} label="Detections per day" /></div>
          <p className="px-4 pb-3 text-2xs text-muted">Security detections per day (WIB), last {d.trend.length} day{d.trend.length === 1 ? '' : 's'}</p>
        </Card>
        <Card>
          <CardTitle title="Risk" /><Bars list={d.bands} />
          <CardTitle title="Status" /><Bars list={d.statuses} />
        </Card>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Card><CardTitle title="MITRE ATT&CK tactics" /><Bars list={d.tactics} href={filter('tactic')} /></Card>
        <Card><CardTitle title="Top detection types" /><Bars list={d.types} href={filter('type')} /></Card>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Entities title="Top victims" list={d.topVictims} kind="victims" />
        <Entities title="Top offenders" list={d.topOffenders} kind="offenders" />
      </div>
      <Card className="pb-1">
        <CardTitle title="Open high-risk detections" icon={AlertTriangle} />
        {d.recent.length ? <Table head={['Risk', 'Detection', 'Offender', 'Victim', 'Start']}>
          {d.recent.map(x => (
            <tr key={x.id} className={ROW} onClick={() => openDetection(x.id)}>
              <td><RiskBadge risk={x.risk} band={x.band} /></td><td className="font-semibold">{x.title}</td>
              <td><PartList list={x.offenders} max={1} /></td><td><PartList list={x.victims} max={1} /></td>
              <td className="whitespace-nowrap text-xs text-muted" title={fmtDate(x.start)}>{timeAgo(x.start)}</td>
            </tr>))}
        </Table> : <p className="px-4 pb-4 pt-2 text-xs text-muted">No open high-risk detections. Nice.</p>}
      </Card>
    </div>
  );
}

export function Dashboard() {
  const st = useStatus();
  const [days, setDays] = React.useState(() => String(local.get('dashDays', 7)) as typeof PERIODS[number][0]);
  const fresh = React.useRef(false);
  const q = useQuery({
    queryKey: ['dashboard', days], enabled: !!st.data?.eh.configured, staleTime: 5 * 60_000,
    queryFn: () => getJson<Dash>(`/api/eh/dashboard?days=${days}${fresh.current ? '&fresh=1' : ''}`),
  });
  const refresh = async () => { fresh.current = true; try { await q.refetch(); } finally { fresh.current = false; } };
  return (
    <>
      <QuickLookup />
      <div className="flex flex-wrap items-center gap-3 pt-1">
        <h2 className="text-[15px] font-semibold">NDR overview</h2>
        {q.data && <span className="text-2xs text-muted" title={fmtDate(q.data.cachedAt)}>Updated {timeAgo(q.data.cachedAt)}</span>}
        <div className="ml-auto flex items-center gap-2">
          <Select label="Period" value={days} options={PERIODS} onChange={v => { setDays(v); local.set('dashDays', Number(v)); }} />
          <Button onClick={refresh} disabled={q.isFetching || !st.data?.eh.configured}><RefreshCw className={cn(q.isFetching && 'animate-spin')} />Refresh</Button>
        </div>
      </div>
      {st.isError ? <Card><ErrorNote error={st.error} /></Card>
        : st.data && !st.data.eh.configured ? <SetupCard />
        : q.data ? <Body d={q.data} />
        : q.isError ? <Card><ErrorNote error={q.error} /></Card>
        : <Card><Loading text="Loading RevealX detections… the first load takes a few seconds." /></Card>}
    </>
  );
}
