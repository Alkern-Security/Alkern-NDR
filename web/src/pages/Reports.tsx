// Incident report page: load a RevealX detection (ID or console URL, or "Report" on any detection), add verdict, notes and
// threat intel, then copy as text / Markdown, download .md, or print to PDF. #/reports/<id> loads that detection.
import * as React from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ShieldAlert, Search, FileText, Zap, Copy, Download, Printer } from 'lucide-react';
import { postJson, friendly } from '@/lib/api';
import { downloadText } from '@/lib/format';
import { toast, copyText } from '@/lib/toast';
import { normalizeIoc, type EnrichResponse } from '@/lib/intel';
import { reportStore, reportModel, renderHtml, renderMarkdown, renderText, reportBaseName, printReport, type ReportFields } from '@/lib/report';
import type { PageProps } from '@/lib/route';
import { Card, CardTitle, Button, Input, Textarea, Field, Loading } from '@/components/ui';
import { detectionQuery, useQueueNote } from '@/components/Drawers';

const SELECTS: [keyof ReportFields, string, string[]][] = [
  ['severity', 'Severity', ['auto', 'Critical', 'High', 'Medium', 'Low']],
  ['verdict', 'Verdict', ['Under investigation', 'True positive', 'Benign true positive', 'Suspicious', 'False positive']],
  ['status', 'Status', ['Open', 'Contained', 'Remediated', 'Closed']],
  ['action', 'Action taken', ['None yet', 'Host isolated (XDR)', 'IP / domain blocked on firewall', 'Account disabled', 'Credentials reset', 'Service hardened', 'Tuned / suppressed in RevealX', 'Escalated']],
];
const SELECT_CLS = 'h-8 w-full rounded border border-border bg-surface px-2 text-[13px] text-fg-2 focus:border-primary focus:outline-none';

// Screen look of the report body (print uses its own stylesheet in lib/report.ts).
const ARTICLE = [
  'text-[13px] leading-relaxed text-fg-2',
  '[&_.brand]:flex [&_.brand]:items-center [&_.brand]:justify-between [&_.brand]:gap-4 [&_.brand]:rounded [&_.brand]:border [&_.brand]:border-border/70 [&_.brand]:border-t-2 [&_.brand]:border-t-primary [&_.brand]:bg-surface [&_.brand]:px-4 [&_.brand]:py-3',
  '[&_.brand_img]:h-8 [&_.brand_span]:text-right [&_.brand_span]:font-bold [&_.brand_span]:leading-tight [&_.brand_span]:text-fg [&_.brand_small]:font-medium [&_.brand_small]:text-muted',
  '[&_h1]:mt-4 [&_h1]:text-[18px] [&_h1]:font-semibold [&_h1]:text-fg [&_.meta]:text-2xs [&_.meta]:text-muted',
  '[&_h2]:mb-2 [&_h2]:mt-5 [&_h2]:border-b [&_h2]:border-primary/50 [&_h2]:pb-1 [&_h2]:text-[14px] [&_h2]:font-semibold [&_h2]:text-fg',
  '[&_p]:my-2 [&_.pre]:whitespace-pre-wrap [&_.scroll]:overflow-x-auto [&_table]:w-full [&_table]:border-collapse [&_table]:text-xs',
  '[&_th]:border-b [&_th]:border-border [&_th]:bg-panel-2/60 [&_th]:px-2 [&_th]:py-1.5 [&_th]:text-left [&_th]:font-semibold [&_th]:text-muted',
  '[&_td]:border-b [&_td]:border-border/50 [&_td]:px-2 [&_td]:py-1.5 [&_td]:align-top [&_td]:[overflow-wrap:anywhere] [&_.kv_th]:w-1/4 [&_.kv_th]:bg-transparent [&_.kv_th]:font-normal',
  '[&_a]:text-primary-text hover:[&_a]:underline [&_ul]:list-disc [&_ul]:pl-5 [&_li]:my-1 [&_.foot]:mt-5 [&_.foot]:text-2xs [&_.foot]:text-muted',
  '[&_.sev]:rounded [&_.sev]:px-1.5 [&_.sev]:py-0.5 [&_.sev]:text-2xs [&_.sev]:font-bold [&_.sev-critical]:bg-critical/15 [&_.sev-critical]:text-critical-text [&_.sev-high]:bg-high/15 [&_.sev-high]:text-high',
  '[&_.sev-medium]:bg-medium/15 [&_.sev-medium]:text-medium [&_.sev-low]:bg-low/15 [&_.sev-low]:text-low-text',
].join(' ');

let loadSeq = 0;

export function Reports({ route }: PageProps) {
  const qc = useQueryClient();
  const s = reportStore.use();
  const [busy, setBusy] = React.useState(false);
  const [enrichNote, setEnrichNote] = React.useState('');
  const queue = useQueueNote(busy);
  const setField = (k: keyof ReportFields, v: string) => reportStore.set(st => ({ fields: { ...st.fields, [k]: v } }));

  const load = React.useCallback(async (id: number) => {
    const n = ++loadSeq;
    reportStore.set({ loading: true, intel: [] });
    try {
      const d = await qc.fetchQuery(detectionQuery(id));
      if (n !== loadSeq) return;
      reportStore.set(st => ({ det: d, detInput: String(d.id), iocs: d.iocs.join('\n'), fields: d.ticketId && !st.fields.ticket ? { ...st.fields, ticket: d.ticketId } : st.fields }));
    } catch (e) {
      if (n === loadSeq) toast(friendly(e), 'error');
    } finally {
      if (n === loadSeq) reportStore.set({ loading: false });
    }
  }, [qc]);

  React.useEffect(() => {
    if (/^\d+$/.test(route.arg) && String(reportStore.get().det?.id) !== route.arg) load(Number(route.arg));
  }, [route.key, load]); // eslint-disable-line react-hooks/exhaustive-deps

  const enrich = async () => {
    const iocs = [...new Set(s.iocs.split(/[\s,;]+/).filter(Boolean).map(normalizeIoc))];
    if (!iocs.length) return toast('No indicators to check');
    setBusy(true);
    setEnrichNote('Checking threat intel sources…');
    try {
      const r = await postJson<EnrichResponse>('/api/enrich', { iocs });
      reportStore.set({ intel: r.results });
      setEnrichNote(`${r.results.length} checked${r.rejected.length ? `, ${r.rejected.length} skipped (${r.rejected.map(x => `${x.ioc}: ${x.reason}`).join('; ')})` : ''}.`);
    } catch (e) { setEnrichNote(friendly(e)); } finally { setBusy(false); }
  };

  const model = reportModel(s.det, s.intel, s.fields);
  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(340px,440px)_minmax(0,1fr)]">
      <Card className="h-fit space-y-4 pb-4">
        <CardTitle icon={ShieldAlert} title="RevealX detection" />
        <form className="flex gap-2 px-4" onSubmit={e => {
          e.preventDefault();
          // Accepts an ID or a console URL (".../detections/detail/997222").
          const m = /(\d{1,15})\D*$/.exec(s.detInput.trim());
          if (!m) return toast('Enter a detection ID or URL');
          if (location.hash === `#/reports/${m[1]}`) load(Number(m[1])); else location.hash = `#/reports/${m[1]}`;
        }}>
          <div className="relative flex-1"><Search className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
            <Input value={s.detInput} onChange={e => reportStore.set({ detInput: e.target.value })} placeholder="Detection ID or detection URL" autoComplete="off" spellCheck={false} className="pl-8" aria-label="Detection ID or URL" /></div>
          <Button type="submit" variant="default" size="default"><FileText />Build report</Button>
        </form>
        <p className="px-4 text-2xs text-muted">Or click <b>Report</b> on a detection (Detections page or detection details).</p>
        <div className="grid grid-cols-2 gap-3 px-4">
          <Field label="Analyst"><Input value={s.fields.analyst} onChange={e => setField('analyst', e.target.value)} placeholder="Your name" /></Field>
          <Field label="Ticket / Ref"><Input value={s.fields.ticket} onChange={e => setField('ticket', e.target.value)} placeholder="INC-2026-0012" /></Field>
          {SELECTS.map(([k, label, opts]) => (
            <Field key={k} label={label}><select className={SELECT_CLS} value={s.fields[k]} onChange={e => setField(k, e.target.value)}>
              {opts.map(o => <option key={o} value={o} className="bg-surface text-fg">{o === 'auto' ? 'Auto' : o}</option>)}</select></Field>))}
        </div>
        <Field className="px-4" label="IOC lookup: public IPs / domains / hashes, one per line (filled from the detection; edit freely)">
          <Textarea rows={4} className="font-mono text-xs" spellCheck={false} value={s.iocs} onChange={e => reportStore.set({ iocs: e.target.value })} placeholder={'185.220.101.4\nevil-domain.example'} /></Field>
        <div className="flex flex-wrap items-center gap-3 px-4">
          <Button variant="default" onClick={enrich} disabled={busy}><Zap />Enrich with threat intel</Button>
          <span className="text-xs text-muted">{busy && queue ? queue : enrichNote}</span>
        </div>
        <Field className="px-4" label="Analyst notes">
          <Textarea rows={6} value={s.fields.notes} onChange={e => setField('notes', e.target.value)} placeholder="What you found: PCAP review, owner interview, related EDR alerts…" /></Field>
      </Card>
      <Card className="min-w-0 pb-5">
        <div className="flex flex-wrap gap-2 border-b border-border/60 px-4 py-3">
          <Button onClick={() => copyText(renderText(model), 'Report copied as text')}><Copy />Copy as text</Button>
          <Button onClick={() => copyText(renderMarkdown(model), 'Report copied as Markdown')}><Copy />Copy Markdown</Button>
          <Button onClick={() => downloadText(`${reportBaseName(model)}.md`, renderMarkdown(model), 'text/markdown')}><Download />Download .md</Button>
          <Button variant="default" onClick={() => printReport(model)}><Printer />Print / PDF</Button>
        </div>
        {s.loading ? <Loading text="Loading the detection from RevealX…" />
          : <article className={`px-5 pt-4 ${ARTICLE}`} dangerouslySetInnerHTML={{ __html: renderHtml(model) }} />}
      </Card>
    </div>
  );
}
