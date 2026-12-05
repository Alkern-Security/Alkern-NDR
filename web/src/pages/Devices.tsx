// Devices page: what RevealX sees on the wire, with each device's security detections over the last 30 days.
// #/devices/<id> opens the device drawer; #/devices?q=<term> fills the search (global search "more" link).
import * as React from 'react';
import { useInfiniteQuery } from '@tanstack/react-query';
import { RefreshCw, Search, ExternalLink } from 'lucide-react';
import { getJson } from '@/lib/api';
import { fmtDate, fmtN, timeAgo } from '@/lib/format';
import { cn } from '@/lib/utils';
import { createStore } from '@/lib/store';
import { local, useStatus, DEVICE_ROLES, type DeviceList } from '@/lib/ndr';
import type { PageProps } from '@/lib/route';
import { Card, Toolbar, Meta, Select, Input, Button, LinkButton, Loading, ErrorNote, SetupCard, Table, ROW, Pill, Sub } from '@/components/ui';
import { useDrawers } from '@/components/Drawers';

const state = createStore({ term: '', role: '', days: '7', risky: local.get('devRisky', true) });
const ROLES: [string, string][] = [['', 'All roles'], ...DEVICE_ROLES];
const DAYS: [string, string][] = [['1', 'Active last 24 hours'], ['7', 'Active last 7 days'], ['30', 'Active last 30 days']];

export function Devices({ route }: PageProps) {
  const st = useStatus();
  const { openDevice } = useDrawers();
  const s = state.use();
  const [q, setQ] = React.useState(s.term.trim());
  React.useEffect(() => { const t = setTimeout(() => setQ(s.term.trim()), 400); return () => clearTimeout(t); }, [s.term]);

  React.useEffect(() => {
    const term = route.query.get('q');
    if (term) { state.set({ term }); setQ(term); history.replaceState(null, '', '#/devices'); }
    if (/^\d+$/.test(route.arg)) openDevice(Number(route.arg));
  }, [route.key]); // eslint-disable-line react-hooks/exhaustive-deps

  const params = new URLSearchParams({ days: s.days });
  if (q) params.set('q', q);
  if (s.role) params.set('role', s.role);
  if (s.risky) params.set('risky', '1');
  const list = useInfiniteQuery({
    queryKey: ['devices', params.toString()], enabled: !!st.data?.eh.configured, initialPageParam: 0, staleTime: 5 * 60_000,
    queryFn: ({ pageParam }) => getJson<DeviceList>(`/api/eh/devices?offset=${pageParam}&${params}`),
    getNextPageParam: (last, all) => (last.more ? all.reduce((n, p) => n + p.items.length, 0) : undefined),
  });
  const items = list.data?.pages.flatMap(p => p.items) ?? [];
  const more = list.data?.pages.at(-1)?.more;

  if (st.data && !st.data.eh.configured) return <SetupCard />;
  return (
    <Card className="pb-3">
      <Toolbar>
        <div className="relative w-full max-w-[320px]"><Search className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
          <Input value={s.term} onChange={e => state.set({ term: e.target.value })} placeholder="Search device name, IP or MAC…" autoComplete="off" spellCheck={false} className="pl-8" aria-label="Search devices" /></div>
        <Select label="Device role" value={s.role} options={ROLES} onChange={v => state.set({ role: v })} />
        <Select label="Active within" value={s.days} options={DAYS} onChange={v => state.set({ days: v })} disabled={s.risky} />
        <label className="flex items-center gap-1.5 text-xs text-fg-2"><input type="checkbox" checked={s.risky} className="accent-primary"
          onChange={e => { state.set({ risky: e.target.checked }); local.set('devRisky', e.target.checked); }} />With detections only</label>
        <Button onClick={() => list.refetch()} disabled={list.isFetching}><RefreshCw className={cn(list.isFetching && 'animate-spin')} />Refresh</Button>
      </Toolbar>
      {list.data && <Meta>{fmtN(items.length)} device{items.length === 1 ? '' : 's'} shown{more ? ' (more available)' : ''}. {s.risky ? 'Devices in security detections of the last 30 days, high-risk first.' : 'Detection counts cover security detections of the last 30 days.'}</Meta>}
      {list.isError ? <ErrorNote error={list.error} />
        : !list.data ? <Loading text="Loading devices…" />
        : <Table head={['Device', 'IP / MAC', 'Role', 'Vendor / model', 'Detections (30 d)', 'Last seen', '']}
          empty={!items.length && (s.risky ? 'No device matching these filters is in a security detection of the last 30 days.' : 'No devices match these filters.')}>
          {items.map(d => (
            <tr key={d.id} className={ROW} onClick={e => { if (!(e.target as HTMLElement).closest('a,button')) openDevice(d.id); }}>
              <td className="min-w-[200px] break-all"><b className="font-semibold">{d.name}</b>{d.critical && <Pill tone="bad" className="ml-1.5">critical</Pill>}{d.watchlist && <Pill tone="warn" className="ml-1.5">watchlist</Pill>}
                {d.dns && d.dns !== d.name && <Sub>{d.dns}</Sub>}</td>
              <td className="whitespace-nowrap font-mono text-xs">{d.ip || '-'}{d.mac && <Sub className="font-mono">{d.mac}</Sub>}</td>
              <td className="whitespace-nowrap text-xs">{d.role || '-'}</td>
              <td className="text-xs">{d.vendor || '-'}{d.model && <Sub>{d.model}</Sub>}</td>
              <td className="whitespace-nowrap">{d.detections ? <><b className={d.highRisk ? 'text-critical-text' : 'text-medium'}>{fmtN(d.detections)}</b>{d.highRisk ? <Sub>{fmtN(d.highRisk)} high risk</Sub> : null}</> : <span className="text-muted">0</span>}</td>
              <td className="whitespace-nowrap text-xs text-muted" title={fmtDate(d.lastSeen)}>{timeAgo(d.lastSeen)}</td>
              <td className="text-right"><LinkButton variant="ghost" href={d.link} target="_blank" rel="noopener" title="Open in RevealX" aria-label="Open in RevealX"><ExternalLink /></LinkButton></td>
            </tr>))}
        </Table>}
      {list.hasNextPage && <div className="mt-3 flex justify-center"><Button onClick={() => list.fetchNextPage()} disabled={list.isFetchingNextPage}>{list.isFetchingNextPage ? 'Loading…' : 'Load more'}</Button></div>}
    </Card>
  );
}
