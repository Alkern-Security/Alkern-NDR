// Lookup History: previous IOC lookups saved in this browser (search, verdict filter, CSV, delete).
import * as React from 'react';
import { Search, Download, Trash2 } from 'lucide-react';
import { fmtDate, timeAgo } from '@/lib/format';
import { toast } from '@/lib/toast';
import { History, exportHistory, TYPE_SHORT } from '@/lib/intel';
import { Card, Toolbar, Input, Select, Button, ConfirmButton, Table, ROW, VerdictBadge } from '@/components/ui';

const VERDICTS: [string, string][] = [['', 'All verdicts'], ['Malicious', 'Malicious'], ['Suspicious', 'Suspicious'], ['No detections', 'No detections'], ['Unknown', 'Unknown']];

export function HistoryPage() {
  const all = History.use();
  const [q, setQ] = React.useState('');
  const [verdict, setVerdict] = React.useState('');
  const term = q.trim().toLowerCase();
  const list = all.filter(e => (!verdict || e.label === verdict) && (!term || [e.ioc, e.id, e.family, e.note].some(x => String(x || '').toLowerCase().includes(term))));
  return (
    <Card className="pb-3">
      <Toolbar>
        <div className="relative w-full max-w-[320px]"><Search className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
          <Input value={q} onChange={e => setQ(e.target.value)} placeholder="Search IOC, lookup ID, family or note" autoComplete="off" className="pl-8" aria-label="Search history" /></div>
        <Select label="Filter by verdict" value={verdict} options={VERDICTS} onChange={setVerdict} />
        <span className="text-2xs text-muted">{list.length} of {all.length} lookups</span>
        <span className="ml-auto flex gap-2">
          <Button onClick={exportHistory}><Download />Export CSV</Button>
          <ConfirmButton variant="danger" onConfirm={() => { History.clear(); toast('History cleared'); }}><Trash2 />Clear all</ConfirmButton>
        </span>
      </Toolbar>
      <Table head={['Lookup ID', 'IOC', 'Type', 'Verdict', 'Confidence', 'Family', 'When', '']}
        empty={!list.length && <>No lookups yet. Try the <a className="text-primary-text hover:underline" href="#/lookup">Lookup</a> page.</>}>
        {list.map(e => (
          <tr key={e.id} className={ROW} onClick={ev => { if (!(ev.target as HTMLElement).closest('button')) location.hash = `#/lookup/id/${encodeURIComponent(e.id)}`; }}>
            <td className="whitespace-nowrap font-mono text-xs">{e.id}</td>
            <td className="max-w-[340px] truncate font-mono text-xs" title={e.ioc}>{e.ioc}</td>
            <td>{TYPE_SHORT[e.type] || e.type}</td>
            <td><VerdictBadge label={e.label} /></td>
            <td>{e.confidence ? `${e.confidence}%` : '-'}</td>
            <td>{e.family || '-'}</td>
            <td className="whitespace-nowrap text-xs text-muted" title={fmtDate(e.checkedAt)}>{timeAgo(e.checkedAt)}</td>
            <td className="text-right"><button type="button" title="Delete" aria-label="Delete" className="rounded p-1 text-muted hover:bg-elevated hover:text-critical-text"
              onClick={() => { History.remove(e.id); toast('Lookup deleted'); }}><Trash2 className="size-4" /></button></td>
          </tr>))}
      </Table>
    </Card>
  );
}
