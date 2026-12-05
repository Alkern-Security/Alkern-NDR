// App shell: collapsible sidebar (wordmark, grouped nav, ExtraHop status), top bar with breadcrumb,
// global search (Ctrl+K or "/") and the analyst chip, scrolling main.
import * as React from 'react';
import { LayoutGrid, ShieldAlert, Network, ArrowLeftRight, Search, History, FileText, Settings, PanelLeftClose, PanelLeftOpen, ChevronRight, Monitor, FlaskConical } from 'lucide-react';
import { cn } from '@/lib/utils';
import { getJson } from '@/lib/api';
import { fmtN, timeAgo } from '@/lib/format';
import { classifyIoc, normalizeIoc, TYPE_LABEL } from '@/lib/intel';
import { useStatus, partName, getSettings, settingsStore, type SearchResult } from '@/lib/ndr';
import { useDrawers } from '@/components/Drawers';

type Icon = React.ComponentType<{ className?: string }>;
// Same hash routes as the old front end (#/home, #/detections, ...).
export const NAV: [string, [string, string, Icon][]][] = [
  ['Monitoring', [['home', 'Dashboard', LayoutGrid], ['detections', 'Detections', ShieldAlert], ['devices', 'Devices', Network], ['sync', 'Sync (XDR)', ArrowLeftRight]]],
  ['Investigation', [['lookup', 'IOC Lookup', Search], ['history', 'Lookup History', History], ['reports', 'Reports', FileText]]],
  ['System', [['settings', 'Settings', Settings]]],
];

const COLLAPSED = 'sidebar-collapsed';
const readCollapsed = () => { try { return localStorage.getItem(COLLAPSED) === '1'; } catch { return false; } };

function SystemStatus({ small }: { small: boolean }) {
  const st = useStatus();
  const s = st.data;
  const on = s ? s.sources.filter(x => x.configured).length : 0;
  const [dot, title, sub] = st.isError ? ['bg-critical', 'Server offline', 'Run start.bat']
    : !s ? ['bg-muted', 'Checking…', '']
    : s.demo ? ['bg-brand', 'Demo data', 'Fictional sample network']
    : s.eh.configured ? ['bg-healthy', `ExtraHop ${s.eh.mode}`, `${on}/${s.sources.length} intel sources connected`]
    : ['bg-medium', 'ExtraHop not set up', `${on}/${s.sources.length} intel sources connected`];
  if (small) return <span className={cn('size-2 rounded-full', dot)} title={`${title}${sub ? ` · ${sub}` : ''}`} />;
  return (
    <div className="min-w-0 flex-1 text-2xs leading-4">
      <div className="flex items-center gap-1.5 truncate text-fg-2"><span className={cn('size-1.5 shrink-0 rounded-full', dot)} />{title}</div>
      {sub && <div className="truncate text-muted">{sub}</div>}
      <div className="truncate text-muted">Read-only · v{s?.version || '-'}</div>
    </div>
  );
}

type Row = { icon: Icon; main: string; sub: string; warn?: boolean; go: () => void; more?: boolean };

function GlobalSearch() {
  const { openDetection } = useDrawers();
  const st = useStatus();
  const [term, setTerm] = React.useState('');
  const [open, setOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [groups, setGroups] = React.useState<{ title: string; rows: Row[] }[] | null>(null);
  const [active, setActive] = React.useState(0);
  const input = React.useRef<HTMLInputElement>(null);
  const box = React.useRef<HTMLDivElement>(null);
  const seq = React.useRef(0);

  React.useEffect(() => {
    const t = term.trim();
    const n = ++seq.current;
    if (t.length < 2) { setGroups(null); setBusy(false); return; }
    setBusy(true);
    const timer = setTimeout(async () => {
      let d: SearchResult = { term: t, devices: [], detections: [] };
      try { if (st.data?.eh.configured) d = await getJson<SearchResult>(`/api/eh/search?q=${encodeURIComponent(t)}`); } catch { /* still offer the IOC lookup */ }
      if (n !== seq.current) return;
      const g: { title: string; rows: Row[] }[] = [];
      const kind = classifyIoc(normalizeIoc(t));
      if (kind) g.push({ title: 'IOC lookup', rows: [{ icon: Search, main: `Look up ${t}`, sub: `${TYPE_LABEL[kind]} in threat intel sources`, go: () => { location.hash = `#/lookup/${encodeURIComponent(t)}`; } }] });
      if (d.devices.length) g.push({ title: 'Devices', rows: [
        ...d.devices.map(x => ({ icon: Monitor, main: x.name, sub: [x.ip, x.role, x.detections ? `${x.detections} detections` : ''].filter(Boolean).join(' · '), warn: (x.highRisk || 0) > 0, go: () => { location.hash = `#/devices/${x.id}`; } })),
        ...(d.deviceMore ? [{ icon: ChevronRight, main: `Search Devices for "${t}"`, sub: '', more: true, go: () => { location.hash = `#/devices?q=${encodeURIComponent(t)}`; } }] : [])] });
      const total = d.detectionTotal || 0;
      if (d.detections.length) g.push({ title: `Detections, last 30 days${total > d.detections.length ? ` (${fmtN(total)})` : ''}`, rows: [
        ...d.detections.map(x => ({ icon: ShieldAlert, main: x.title, sub: `Risk ${x.risk ?? '-'} · ${x.offenders.concat(x.victims).slice(0, 2).map(partName).join(' → ') || '-'} · ${timeAgo(x.start)}`, warn: x.band === 'High', go: () => openDetection(x.id) })),
        ...(total > d.detections.length ? [{ icon: ChevronRight, main: `Show all ${fmtN(total)} in Detections`, sub: '', more: true, go: () => { location.hash = `#/detections?q=${encodeURIComponent(t)}&days=30&status=&scope=all`; } }] : [])] });
      setGroups(g);
      setActive(0);
      setBusy(false);
      setOpen(true);
    }, 350);
    return () => clearTimeout(timer);
  }, [term, st.data?.eh.configured, openDetection]);

  React.useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement as HTMLElement)?.tagName || '');
      if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') || (e.key === '/' && !typing)) { e.preventDefault(); input.current?.focus(); input.current?.select(); }
    };
    const click = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('keydown', key);
    document.addEventListener('click', click);
    return () => { document.removeEventListener('keydown', key); document.removeEventListener('click', click); };
  }, []);

  const rows = (groups || []).flatMap(g => g.rows);
  const pick = (i: number) => { const r = rows[i]; if (!r) return; setOpen(false); input.current?.blur(); r.go(); };
  let i = 0;
  return (
    <div ref={box} className="relative w-full max-w-[460px]">
      <Search className="pointer-events-none absolute left-2.5 top-2 size-4 text-muted" />
      <input ref={input} type="search" value={term} onChange={e => { setTerm(e.target.value); setOpen(true); }} onFocus={() => term.trim().length >= 2 && setOpen(true)}
        onKeyDown={e => {
          if (e.key === 'ArrowDown') { e.preventDefault(); setActive(a => (rows.length ? (a + 1) % rows.length : 0)); }
          else if (e.key === 'ArrowUp') { e.preventDefault(); setActive(a => (rows.length ? (a - 1 + rows.length) % rows.length : 0)); }
          else if (e.key === 'Enter') { e.preventDefault(); pick(active); }
          else if (e.key === 'Escape') { setOpen(false); input.current?.blur(); }
        }}
        placeholder="Search device, IP, detection, domain…" autoComplete="off" spellCheck={false} aria-label="Search everything"
        className="h-8 w-full rounded border border-border bg-surface pl-8 pr-14 text-[13px] text-fg placeholder:text-muted focus:border-primary focus:outline-none" />
      <kbd className="pointer-events-none absolute right-2 top-1.5 rounded border border-border px-1.5 text-2xs text-muted">Ctrl K</kbd>
      {open && term.trim().length >= 2 && (
        <div className="absolute left-0 right-0 top-10 z-40 max-h-[70vh] overflow-y-auto rounded-lg border border-border bg-panel py-1 shadow-2xl">
          {busy && !groups ? <p className="loading px-4 py-3 text-xs text-muted">Searching…</p>
            : groups && !groups.length ? <p className="px-4 py-3 text-xs text-muted">Nothing found for "{term.trim()}".</p>
            : (groups || []).map(g => (
              <div key={g.title} className="py-1">
                <div className="px-3 pb-1 pt-1.5 text-2xs font-semibold uppercase tracking-wider text-muted">{g.title}</div>
                {g.rows.map(r => { const n = i++; const Ic = r.icon; return (
                  <button key={n} type="button" onMouseDown={e => { e.preventDefault(); pick(n); }} onMouseEnter={() => setActive(n)}
                    className={cn('flex w-full items-start gap-2.5 px-3 py-1.5 text-left', n === active && 'bg-elevated', r.more && 'text-xs text-primary-text')}>
                    {!r.more && <Ic className="mt-0.5 size-4 shrink-0 text-muted" />}
                    <span className="min-w-0"><span className={cn('block truncate', !r.more && 'text-[13px] font-medium', r.warn && 'text-critical-text')}>{r.main}{r.more && ' →'}</span>
                      {r.sub && <span className="block truncate text-2xs text-muted">{r.sub}</span>}</span>
                  </button>); })}
              </div>))}
        </div>
      )}
    </div>
  );
}

/** Shown while the server runs with DEMO=1, so a screenshot or a shared screen never passes for a live network. */
function DemoBadge() {
  const st = useStatus();
  if (!st.data?.demo) return null;
  return (
    <span title="DEMO=1: fictional data for a sample network. No appliance, console or threat intel source is contacted."
      className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-brand/50 bg-brand/15 px-2.5 py-1 text-2xs font-semibold text-fg-2">
      <FlaskConical className="size-3.5 text-brand" />Demo data
    </span>
  );
}

function UserChip() {
  const s = settingsStore.use();
  const name = s.name || getSettings().name || 'Analyst';
  const initials = name.split(/\s+/).map(w => w[0]).join('').slice(0, 2).toUpperCase();
  return (
    <a href="#/settings" title="Profile settings" className="flex items-center gap-2 rounded px-1.5 py-1 hover:bg-elevated">
      <span className="grid size-7 place-items-center rounded-full bg-brand/25 text-2xs font-bold text-fg">{initials}</span>
      <span className="hidden leading-tight md:block"><span className="block text-xs font-medium text-fg">{name}</span>{s.team && <span className="block text-2xs text-muted">{s.team}</span>}</span>
    </a>
  );
}

export function AppShell({ route, children }: { route: string; children: React.ReactNode }) {
  const [small, setSmall] = React.useState(readCollapsed);
  const toggle = () => setSmall(v => { try { localStorage.setItem(COLLAPSED, v ? '0' : '1'); } catch { /* optional */ } return !v; });
  const crumb = NAV.flatMap(([g, items]) => items.map(([k, l]) => ({ g, k, l }))).find(x => x.k === route);
  return (
    <div className={cn('grid h-screen grid-rows-[100%] overflow-hidden', small ? 'grid-cols-[60px_1fr]' : 'grid-cols-[224px_1fr]')}>
      <aside className="flex min-h-0 flex-col border-r border-border/60 bg-surface">
        <a href="#/home" className={cn('flex items-center gap-2.5 border-b border-border/60 py-4', small ? 'justify-center px-2' : 'px-4')}>
          <img src="/assets/logo.svg" alt="" className="size-7 object-contain" />
          {!small && <span className="flex items-baseline gap-2" title="Alkern NDR">
            <span className="bg-gradient-to-r from-fg via-primary-text to-primary bg-clip-text text-[20px] font-bold leading-none tracking-tight text-transparent">Alkern</span>
            <span className="text-[11px] font-bold uppercase leading-none tracking-[0.08em] text-brand">NDR</span>
          </span>}
        </a>
        <nav className="flex-1 overflow-y-auto px-2 py-3">
          {NAV.map(([group, items]) => (
            <div key={group} className="mb-3">
              {small ? <div className="mx-2 mb-2 h-px bg-border/60" /> : <div className="px-2 pb-1 text-2xs font-semibold uppercase tracking-wider text-muted">{group}</div>}
              {items.map(([key, label, Icon]) => (
                <a key={key} href={`#/${key}`} title={small ? label : undefined} aria-label={label}
                  className={cn('relative flex h-8 items-center gap-2.5 rounded px-2 text-fg-2 hover:bg-elevated hover:text-fg', small && 'justify-center',
                    route === key && 'bg-elevated text-fg before:absolute before:-left-2 before:top-1.5 before:h-5 before:w-0.5 before:rounded before:bg-brand')}>
                  <Icon className="size-4 shrink-0" />{!small && <span className="flex-1">{label}</span>}
                </a>
              ))}
            </div>
          ))}
        </nav>
        <div className={cn('flex items-center gap-2 border-t border-border/60 py-2', small ? 'flex-col justify-center px-2' : 'px-4')}>
          <SystemStatus small={small} />
          <button type="button" onClick={toggle} className="rounded p-1.5 text-muted hover:bg-elevated hover:text-fg" aria-label={small ? 'Expand sidebar' : 'Collapse sidebar'} title={small ? 'Expand sidebar' : 'Collapse sidebar'}>
            {small ? <PanelLeftOpen className="size-4" /> : <PanelLeftClose className="size-4" />}</button>
        </div>
      </aside>
      <div className="flex min-h-0 min-w-0 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-4 border-b border-border/60 bg-bg/80 px-6">
          {crumb && <nav aria-label="Breadcrumb" className="hidden items-center gap-1.5 whitespace-nowrap text-xs text-muted xl:flex">
            {crumb.g}<ChevronRight className="size-3" /><a href={`#/${crumb.k}`} className="text-fg-2 hover:text-fg">{crumb.l}</a></nav>}
          <div className="flex min-w-0 flex-1 justify-center"><GlobalSearch /></div>
          <DemoBadge />
          <UserChip />
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto px-8 py-6">{children}</main>
      </div>
    </div>
  );
}
