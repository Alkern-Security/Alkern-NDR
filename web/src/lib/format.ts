// Times in WIB (Asia/Jakarta), one format everywhere.
const TZ = 'Asia/Jakarta';

export function fmtDate(v: string | number | null | undefined) {
  if (!v) return '-';
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return String(v);
  return d.toLocaleString('en-GB', { timeZone: TZ, day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) + ' WIB';
}
/** Same as fmtDate without the " WIB" suffix (reports state the time zone once in the header). */
export const fmtLocal = (v: string | number | null | undefined) => (v ? fmtDate(v).replace(/ WIB$/, '') : '');
export const fmtTime = (d: Date) => d.toLocaleTimeString('en-GB', { timeZone: TZ, hour: '2-digit', minute: '2-digit' });

export function timeAgo(v: string | number | null | undefined) {
  if (!v) return '-';
  const s = (Date.now() - new Date(v).getTime()) / 1000;
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
export const when = (v?: string | null) => (v ? `${fmtDate(v)} · ${timeAgo(v)}` : '');

export const fmtN = (n: number | null | undefined) => Number(n || 0).toLocaleString('en-US');
export const plural = (n: number, w: string) => `${fmtN(n)} ${w}${n === 1 ? '' : 's'}`;

export function fmtBytes(n?: number) {
  if (!n) return '';
  const u = ['bytes', 'KB', 'MB', 'GB'];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return i ? `${n.toLocaleString()} bytes (${(n / 1024 ** i).toFixed(1)} ${u[i]})` : `${n} bytes`;
}

export function duration(a?: string | null, b?: string | null) {
  if (!a || !b) return '';
  const s = Math.max(0, (new Date(b).getTime() - new Date(a).getTime()) / 1000);
  return s < 60 ? `${Math.round(s)} s` : s < 3600 ? `${Math.round(s / 60)} min` : s < 86400 ? `${(s / 3600).toFixed(1)} h` : `${(s / 86400).toFixed(1)} d`;
}

/** Today's date parts in WIB. */
function wibParts(d = new Date()) {
  const w = new Date(d.getTime() + 7 * 3600 * 1000);
  const p2 = (n: number) => String(n).padStart(2, '0');
  return { ymd: `${w.getUTCFullYear()}${p2(w.getUTCMonth() + 1)}${p2(w.getUTCDate())}`, hm: `${p2(w.getUTCHours())}${p2(w.getUTCMinutes())}`, iso: `${w.getUTCFullYear()}-${p2(w.getUTCMonth() + 1)}-${p2(w.getUTCDate())}` };
}
export const todayWib = () => wibParts().iso;

/** Document reference: NDR-<kind>-<yyyymmdd>-<last 6 of the object id, or hhmm>, e.g. NDR-IR-20261014-997222. */
export function docRef(kind: string, id?: string | number | null) {
  const { ymd, hm } = wibParts();
  const tail = String(id ?? '').replace(/[^A-Za-z0-9]/g, '').slice(-6).toUpperCase() || hm;
  return `NDR-${kind}-${ymd}-${tail}`;
}

/** CSV with a BOM (Excel), formula-safe cells. */
export function downloadCsv(name: string, cols: [string, string][], rows: Record<string, unknown>[]) {
  const cell = (v: unknown) => { let s = String(v ?? ''); if (/^[=+\-@]/.test(s)) s = `'${s}`; return `"${s.replace(/"/g, '""')}"`; };
  const csv = [cols.map(c => cell(c[1])).join(','), ...rows.map(r => cols.map(([k]) => cell(r[k])).join(','))].join('\r\n');
  saveBlob(new Blob(['﻿' + csv], { type: 'text/csv' }), name);
}
export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  Object.assign(document.createElement('a'), { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const downloadText = (name: string, text: string, type = 'text/plain') => saveBlob(new Blob([text], { type }), name);
