// Alkern NDR front end: hash routes (#/home, #/detections, #/devices/<id>, #/lookup/<ioc>, #/reports/<id>, …).
import * as React from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppShell, NAV } from '@/components/AppShell';
import { DrawerHost } from '@/components/Drawers';
import { PageHead } from '@/components/ui';
import { Toaster } from '@/lib/toast';
import type { Route, PageProps } from '@/lib/route';
import { Dashboard } from '@/pages/Dashboard';
import { Detections } from '@/pages/Detections';
import { Devices } from '@/pages/Devices';
import { Lookup } from '@/pages/Lookup';
import { HistoryPage } from '@/pages/History';
import { Reports } from '@/pages/Reports';
import { SettingsPage } from '@/pages/Settings';
import { SyncPage } from '@/pages/Sync';

const qc = new QueryClient({ defaultOptions: { queries: { retry: 1, staleTime: 30_000, refetchOnWindowFocus: false } } });

const PAGES: Record<string, [string, string, (p: PageProps) => React.ReactElement]> = {
  home: ['Dashboard', 'Network detections from ExtraHop RevealX: volume, attack stages and the devices involved.', Dashboard],
  detections: ['Detections', 'Security detections from RevealX. Open one to see participants, MITRE ATT&CK and related activity.', Detections],
  devices: ['Devices', 'Devices RevealX sees on the wire, with their detections over the last 30 days.', Devices],
  sync: ['Sync (XDR)', 'Every device RevealX sees against every SentinelOne agent: matched, network only, XDR only.', SyncPage],
  lookup: ['IOC Lookup', 'Check an IP address, domain or file hash against multiple threat intelligence sources.', Lookup],
  history: ['Lookup History', 'Previous lookups saved in this browser.', HistoryPage],
  reports: ['Incident Reports', 'Turn a RevealX detection into an incident report.', Reports],
  settings: ['Settings', 'Profile, ExtraHop connection and threat intel sources.', SettingsPage],
};
const ROUTES = new Set(NAV.flatMap(([, items]) => items.map(([k]) => k)));

let hashSeq = 0;
function readRoute(): Route {
  const [pathPart, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const parts = pathPart.split('/');
  const page = ROUTES.has(parts[0]) ? parts[0] : 'home';
  let arg = '';
  try { arg = parts.slice(1).map(decodeURIComponent).join('/'); } catch { arg = parts.slice(1).join('/'); }
  return { page, arg, query: new URLSearchParams(query), key: ++hashSeq };
}

function useRoute() {
  const [route, setRoute] = React.useState(readRoute);
  React.useEffect(() => { const on = () => setRoute(readRoute()); addEventListener('hashchange', on); return () => removeEventListener('hashchange', on); }, []);
  return route;
}

function App() {
  const route = useRoute();
  const [title, sub, Page] = PAGES[route.page];
  React.useEffect(() => { document.title = `${title} · Alkern NDR`; }, [title]);
  return (
    <DrawerHost route={route.page}>
      <AppShell route={route.page}>
        <div className="mx-auto max-w-[1600px] space-y-4">
          <PageHead title={title} sub={sub} />
          <Page route={route} />
        </div>
      </AppShell>
    </DrawerHost>
  );
}

createRoot(document.getElementById('root')!).render(<QueryClientProvider client={qc}><App /><Toaster /></QueryClientProvider>);
