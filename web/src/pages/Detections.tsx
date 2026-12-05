// Detections page: RevealX detections with filters, CSV export and "Load more"; a row opens the detection drawer.
// Links carry filters: #/detections?risk=80&category=sec.lateral (dashboard) or #/detections/id/<id> (opens the drawer).
import * as React from 'react';
import { useInfiniteQuery } from '@tanstack/react-query';
import { RefreshCw, Download, Search, FileText, X } from 'lucide-react';
import { getJson } from '@/lib/api';
import { fmtDate, fmtN, timeAgo, downloadCsv, todayWib } from '@/lib/format';
import { toast } from '@/lib/toast';
import { cn } from '@/lib/utils';
import { createStore } from '@/lib/store';
import { useStatus, partName, STAGES, type DetectionList } from '@/lib/ndr';
import type { PageProps } from '@/lib/route';
import { Card, Toolbar, Meta, Select, Input, Button, LinkButton, Loading, ErrorNote, SetupCard, Table, ROW, RiskBadge, StatusBadge, PartList, Sub } from '@/components/ui';
import { useDrawers } from '@/components/Drawers';

type Filters = { scope: string; status: string; risk: string; category: string; days: string };
const DEFAULTS: Filters = { scope: 'security', status: 'open', risk: '', category: '', days: '7' };
const EXTRA_LABEL: Record<string, string> = { type: 'Type', tactic: 'MITRE tactic', device: 'Device' };
// Filters survive page changes, as in the old single page.
const state = createStore<{ f: Filters; extra: Record<string, string>; term: string }>({ f: DEFAULTS, extra: {}, term: '' });

const OPTS = {
  scope: [['security', 'Security'], ['ops', 'Operations (perf)'], ['all', 'All detections']],
  status: [['', 'All statuses'], ['open', 'Open (not closed)'], ['new', 'New'], ['in_progress', 'In progress'], ['acknowledged', 'Acknowledged'], ['closed', 'Closed']],
  risk: [['', 'Any risk'], ['80', 'High (80+)'], ['31', 'Medium and up (31+)']],
  category: [['', 'All stages'], ...STAGES],
  days: [['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['14', 'Last 14 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days']],
} as Record<keyof Filters, [string, string][]>;
const LABEL: Record<keyof Filters, string> = { scope: 'Detection kind', status: 'Status', risk: 'Risk score', category: 'Attack stage', days: 'Period' };

function useDebounced<T>(v: T, ms: number) {
  const [d, setD] = React.useState(v);
  React.useEffect(() => { const t = setTimeout(() => setD(v), ms); return () => clearTimeout(t); }, [v, ms]);
  return d;
}

export function Detections({ route }: PageProps) {
  const st = useStatus();
  const { openDetection } = useDrawers();
  const { f, extra, term } = state.use();
  const q = useDebounced(term.trim(), 400);
  const fresh = React.useRef(false);

  // Hash → filters / drawer, then the hash goes back to #/detections (the filters live on the page).
  React.useEffect(() => {
    const m = /^id\/(\d+)$/.exec(route.arg);
    if (m) openDetection(Number(m[1]));
    const qy = route.query;
    if ([...qy.keys()].length) {
      const nf = Object.fromEntries((Object.keys(DEFAULTS) as (keyof Filters)[]).map(k => [k, qy.get(k) ?? DEFAULTS[k]])) as Filters;
      // A dashboard link to a stage or risk shows all statuses of that period, not only open ones.
      if (!qy.has('status')) nf.status = qy.has('risk') ? 'open' : '';
      state.set({ f: nf, extra: Object.fromEntries(['type', 'tactic', 'device'].filter(k => qy.get(k)).map(k => [k, qy.get(k)!])), term: qy.get('q') || '' });
      history.replaceState(null, '', '#/detections');
    }
  }, [route.key]); // eslint-disable-line react-hooks/exhaustive-deps

  const params = React.useMemo(() => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(f)) if (v) p.set(k, v);
    for (const [k, v] of Object.entries(extra)) p.set(k, v);
    if (q) p.set('q', q);
    return p.toString();
  }, [f, extra, q]);

  const list = useInfiniteQuery({
    queryKey: ['detections', params], enabled: !!st.data?.eh.configured, initialPageParam: 0, staleTime: 5 * 60_000,
    queryFn: ({ pageParam }) => getJson<DetectionList>(`/api/eh/detections?offset=${pageParam}&${params}${fresh.current && pageParam === 0 ? "&fresh=1" : ""}`),
    getNextPageParam: (last, all) => { const n = all.reduce((s, p) => s + p.items.length, 0); return n < last.total ? n : undefined; },
  });
  const items = list.data?.pages.flatMap(p => p.items) ?? [];
  const last = list.data?.pages.at(-1);
  const refresh = async () => { fresh.current = true; try { await list.refetch(); } finally { fresh.current = false; } };
  const setF = (k: keyof Filters, v: string) => state.set(s => ({ f: { ...s.f, [k]: v } }));

  const csv = () => {
    if (!items.length) return toast('Nothing to export');
    const names = (l: { name: string; ip?: string }[]) => l.map(partName).join('; ');
    downloadCsv(`ndr-detections-${todayWib()}.csv`,
      [['id', 'ID'], ['risk', 'Risk'], ['title', 'Detection'], ['typeName', 'Type'], ['off', 'Offenders'], ['vic', 'Victims'], ['stages', 'Stages'], ['tac', 'MITRE tactics'], ['tech', 'MITRE techniques'],
        ['statusLabel', 'Status'], ['assignee', 'Assignee'], ['ticketId', 'Ticket'], ['s', 'Start (WIB)'], ['e', 'End (WIB)'], ['link', 'Link']],
      items.map(d => ({ ...d, off: names(d.offenders), vic: names(d.victims), stages: d.categoryLabels.join('; '), tac: d.tactics.map(t => `${t.id} ${t.name}`).join('; '),
        tech: d.techniques.map(t => `${t.id} ${t.name}`).join('; '), s: fmtDate(d.start), e: d.end ? fmtDate(d.end) : '' })));
  };

  if (st.data && !st.data.eh.configured) return <SetupCard />;
  return (
    <Card className="pb-3">
      <Toolbar>
        <div className="relative w-full max-w-[320px]"><Search className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
          <Input value={term} onChange={e => state.set({ term: e.target.value })} placeholder="Search detection, device, IP, ticket…" autoComplete="off" spellCheck={false} className="pl-8" aria-label="Search detections" /></div>
        {(Object.keys(OPTS) as (keyof Filters)[]).map(k => <Select key={k} label={LABEL[k]} value={f[k]} options={OPTS[k]} onChange={v => setF(k, v)} />)}
        <Button onClick={refresh} disabled={list.isFetching}><RefreshCw className={cn(list.isFetching && 'animate-spin')} />Refresh</Button>
        <Button onClick={csv} title="The detections on screen, for Excel"><Download />CSV</Button>
      </Toolbar>
      <Meta>
        {Object.entries(extra).map(([k, v]) => (
          <button key={k} type="button" title="Remove this filter" onClick={() => state.set(s => { const e = { ...s.extra }; delete e[k]; return { extra: e }; })}
            className="mr-1.5 inline-flex items-center gap-1 rounded border border-primary/40 bg-primary/10 px-1.5 py-0.5 text-primary-text hover:bg-primary/20">{EXTRA_LABEL[k] || k}: {v}<X className="size-3" /></button>))}
        {last && <>{fmtN(items.length)} of {fmtN(last.total)} detections{last.capped ? ' (newest 4,000 in this period)' : ''} · updated {timeAgo(last.cachedAt)} · <a className="text-primary-text hover:underline" href={`${last.console}/extrahop/#/detections`} target="_blank" rel="noopener">Open RevealX</a></>}
      </Meta>
      {list.isError ? <ErrorNote error={list.error} />
        : !list.data ? <Loading text="Loading detections…" />
        : <Table head={['Risk', 'Detection', 'Offender', 'Victim', 'Stage / MITRE', 'Status', 'Start', '']} empty={!items.length && 'No detections match these filters.'}>
          {items.map(d => (
            <tr key={d.id} className={ROW} onClick={e => { if (!(e.target as HTMLElement).closest('a,button')) openDetection(d.id); }}>
              <td className="w-px"><RiskBadge risk={d.risk} band={d.band} /></td>
              <td className="min-w-[220px]"><b className="block font-semibold leading-snug">{d.title}</b>
                <Sub>#{d.id}{d.typeName !== d.title ? ` · ${d.typeName}` : ''}{d.ticketId ? ` · Ticket ${d.ticketId}` : ''}</Sub></td>
              <td className="min-w-[160px] break-words"><PartList list={d.offenders} /></td>
              <td className="min-w-[160px] break-words"><PartList list={d.victims} /></td>
              <td className="min-w-[120px] text-xs">{d.categoryLabels.slice(0, 2).join(', ') || '-'}{d.tactics.length > 0 && <Sub className="font-mono">{d.tactics.map(t => t.id).join(' ')}</Sub>}</td>
              <td><StatusBadge label={d.statusLabel} />{d.assignee && <Sub>{d.assignee}</Sub>}</td>
              <td className="whitespace-nowrap text-xs text-muted" title={fmtDate(d.start)}>{timeAgo(d.start)}</td>
              <td className="whitespace-nowrap text-right"><LinkButton variant="ghost" href={`#/reports/${d.id}`} title="Build an incident report"><FileText />Report</LinkButton></td>
            </tr>))}
        </Table>}
      {list.hasNextPage && <div className="mt-3 flex justify-center"><Button onClick={() => list.fetchNextPage()} disabled={list.isFetchingNextPage}>{list.isFetchingNextPage ? 'Loading…' : 'Load more'}</Button></div>}
    </Card>
  );
}
