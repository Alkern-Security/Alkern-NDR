// Settings: analyst profile, ExtraHop connection (test), threat intel sources, history and cache, privacy notes.
import * as React from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Users, Network, KeyRound, Database, Shield, RefreshCw, Download, Trash2, ExternalLink } from 'lucide-react';
import { getJson, postJson, friendly } from '@/lib/api';
import { toast } from '@/lib/toast';
import { cn } from '@/lib/utils';
import { useStatus, settingsStore, saveSettings } from '@/lib/ndr';
import { History, exportHistory, uniqi, SIGNUP, TYPE_SHORT } from '@/lib/intel';
import { Card, CardTitle, Input, Field, Button, ConfirmButton, Table, Pill, ErrorNote, Loading } from '@/components/ui';
import { SourceLogo } from '@/pages/Lookup';

export function SettingsPage() {
  const qc = useQueryClient();
  const st = useStatus();
  const s = settingsStore.use();
  const hist = History.use();
  const [test, setTest] = React.useState<{ ok: boolean; text: string } | null>(null);
  React.useEffect(() => { st.refetch(); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const d = st.data;

  const testConnection = async () => {
    setTest({ ok: true, text: 'Testing…' });
    try {
      const a = await getJson<{ version: string; platform: string; hostname: string }>('/api/eh/about');
      setTest({ ok: true, text: `OK: RevealX ${a.version}${a.platform ? ` (${a.platform})` : ''}${a.hostname ? `, ${a.hostname}` : ''}` });
    } catch (e) { setTest({ ok: false, text: friendly(e) }); }
  };

  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card className="pb-4">
        <CardTitle icon={Users} title="Profile" sub="Shown in the top bar and pre-filled on reports." />
        <div className="space-y-3 px-4 pt-3">
          <Field label="Analyst name"><Input value={s.name} onChange={e => saveSettings({ name: e.target.value })} placeholder="Your name" /></Field>
          <Field label="Team"><Input value={s.team} onChange={e => saveSettings({ team: e.target.value })} placeholder="Security Operation" /></Field>
        </div>
      </Card>

      <Card className="pb-4 xl:col-span-2">
        <CardTitle icon={Network} title="ExtraHop RevealX" />
        <div className="px-4 pt-3 text-[13px]">
          {st.isError ? <ErrorNote error={st.error} /> : !d ? <Loading text="Checking…" className="px-0" />
            : d.demo ? <p>Demo mode (<code className="font-mono">DEMO=1</code>): fictional data for a sample network. No appliance, SentinelOne console or threat intel source is contacted; restart without <code className="font-mono">DEMO</code> to use your own RevealX.</p>
            : d.eh.configured ? <p>Connected to <a className="text-primary-text hover:underline" href={d.eh.console ?? ''} target="_blank" rel="noopener">{d.eh.console}</a> ({d.eh.mode}). Read-only: Alkern NDR only sends GET and search requests.</p>
            : <p className="text-medium">Not set up. Add <code className="font-mono">EH_URL</code> and <code className="font-mono">EH_API_KEY</code> (or <code className="font-mono">EH_CLIENT_ID</code> / <code className="font-mono">EH_CLIENT_SECRET</code> for RevealX 360) to <code className="font-mono">.env</code>, then restart start.bat.</p>}
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <Button onClick={testConnection}><RefreshCw />Test connection</Button>
            {test && <span className={cn('text-xs', test.text === 'Testing…' ? 'text-muted' : test.ok ? 'text-healthy' : 'text-critical-text')}>{test.text}</span>}
          </div>
        </div>
      </Card>

      <Card className="pb-3 xl:col-span-2">
        <CardTitle icon={KeyRound} title="Threat intel sources" sub={<>API keys live in the <code className="font-mono">.env</code> file next to server.js. Restart start.bat after changing them.</>} />
        <Table head={['Source', 'Status', 'Looks up', '']} empty={!d?.sources.length && (st.isError ? 'Server offline' : 'Loading…')}>
          {d?.sources.map(x => (
            <tr key={x.id}>
              <td><span className="flex items-center gap-2.5"><SourceLogo id={x.id} />{x.name}</span></td>
              <td><Pill tone={x.free || x.configured ? 'good' : 'neutral'}>{d.demo ? 'Demo answers' : x.free ? 'Free, no key' : x.configured ? 'Connected' : 'No API key'}</Pill></td>
              <td className="text-xs text-muted">{uniqi(x.types.map(t => TYPE_SHORT[t])).join(', ')}</td>
              <td className="text-right"><a className="inline-flex items-center gap-1 text-xs text-primary-text hover:underline" href={SIGNUP[x.id]} target="_blank" rel="noopener">
                {x.free ? 'Website' : x.configured ? 'Account' : 'Get a free key'}<ExternalLink className="size-3" /></a></td>
            </tr>))}
        </Table>
      </Card>

      <Card className="pb-4">
        <CardTitle icon={Database} title="Data" sub={`${hist.length} lookups stored in this browser.`} />
        <div className="flex flex-wrap gap-2 px-4 pt-3">
          <Button onClick={exportHistory}><Download />Export history (CSV)</Button>
          <ConfirmButton variant="danger" onConfirm={() => { History.clear(); toast('History cleared'); }}><Trash2 />Clear history</ConfirmButton>
        </div>
        <h4 className="mt-4 px-4 text-2xs font-semibold uppercase tracking-wider text-muted">API usage & cache</h4>
        <p className="px-4 pt-1 text-xs text-fg-2">{d ? [
          d.vt ? `VirusTotal: ${d.vt.usedToday} / ${d.vt.dailyLimit} lookups today (resets 07:00 WIB), max ${d.vt.perMinute}/min${d.vt.queued ? `, ${d.vt.queued} waiting` : ''}.` : '',
          d.cache ? `Cache: ${d.cache.entries} saved results (hashes 24 h, IPs/domains 6 h).` : ''].filter(Boolean).join(' ') : '-'}</p>
        <div className="px-4 pt-3">
          <ConfirmButton variant="danger" onConfirm={() => postJson('/api/cache/clear', {}).then(() => { qc.invalidateQueries({ queryKey: ['status'] }); toast('Lookup cache cleared', 'success'); }).catch(e => toast(friendly(e), 'error'))}>
            <RefreshCw />Clear lookup cache</ConfirmButton>
        </div>
      </Card>

      <Card className="pb-4 xl:col-span-3">
        <CardTitle icon={Shield} title="Privacy" />
        <ul className="list-disc space-y-1 pl-9 pr-4 pt-3 text-xs text-fg-2">
          <li>Alkern NDR only reads from RevealX (GET and search requests); changing a detection, watchlist or tag is blocked in the server.</li>
          <li>Only public IPs, domains and hashes are sent to the threat intel sources. Internal IPs and .local/.corp domains are refused by the server.</li>
          <li>The ExtraHop key, client secret and token stay on the server; history and settings are stored only in this browser.</li>
        </ul>
      </Card>
    </div>
  );
}
