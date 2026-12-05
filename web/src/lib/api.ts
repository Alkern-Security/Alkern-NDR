// Fetch helpers. The browser only ever reads ExtraHop through the server's GET routes (/api/eh/*, read-only);
// the two POSTs (/api/enrich, /api/cache/clear) send JSON, which the server requires (a plain form POST from another site is refused).
export async function getJson<T>(url: string): Promise<T> {
  const r = await fetch(url);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d as T;
}

export async function postJson<T>(url: string, body?: unknown): Promise<T> {
  const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d as T;
}

export const friendly = (e: unknown) => {
  const m = e instanceof Error ? e.message : String(e);
  return m === 'Failed to fetch' ? 'Server not reachable. Double-click start.bat and reload this page.' : m;
};
