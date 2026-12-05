// Own SVG charts (no chart library), colors only from tokens via Tailwind fill-/stroke- classes.
import * as React from 'react';
import { cn } from '@/lib/utils';
import { fmtN } from '@/lib/format';

/** Ranked horizontal bars: name, track, value. One series = the --data token. A row can be a link (filter). */
export function Bars({ list, href, empty = 'None in this period' }: { list: { id?: string; name: string; count: number }[]; href?: (x: { id?: string; name: string }) => string; empty?: string }) {
  if (!list.length) return <p className="px-4 pb-4 pt-2 text-xs text-muted">{empty}</p>;
  const max = Math.max(...list.map(x => x.count)) || 1;
  const sum = list.reduce((s, x) => s + x.count, 0) || 1;
  return (
    <div className="space-y-0.5 px-2 pb-3 pt-2">
      {list.map(x => {
        const body = <>
          <span className="truncate text-fg-2">{x.name}</span>
          <span className="h-2 rounded bg-elevated"><span className="block h-2 rounded bg-data" style={{ width: `${Math.max(0.6, (x.count / max) * 100)}%` }} /></span>
          <span className="w-12 text-right tabular-nums text-fg">{fmtN(x.count)}</span></>;
        const cls = 'grid grid-cols-[minmax(0,42%)_1fr_auto] items-center gap-3 rounded px-2 py-1 text-xs';
        const title = `${x.name}: ${fmtN(x.count)} (${((x.count / sum) * 100).toFixed(1)}%)`;
        return href
          ? <a key={x.id ?? x.name} href={href(x)} title={title} className={cn(cls, 'hover:bg-elevated/70')}>{body}</a>
          : <div key={x.id ?? x.name} title={title} className={cls}>{body}</div>;
      })}
    </div>
  );
}

function useWidth<T extends HTMLElement>() {
  const ref = React.useRef<T>(null);
  const [w, setW] = React.useState(0);
  React.useLayoutEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver(e => setW(Math.round(e[0].contentRect.width)));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  return [ref, w] as const;
}

/** Rounded axis bounds with ~4 gridlines. */
function niceScale(max: number) {
  const span = Math.max(max, 1);
  const raw = span / 4;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map(m => m * mag).find(s => s >= raw)!;
  const hi = Math.ceil((max + span * 0.12) / step) * step || step;
  return { hi, ticks: Array.from({ length: Math.round(hi / step) + 1 }, (_, i) => i * step) };
}
const axisN = (n: number) => (n >= 10000 ? `${+(n / 1000).toFixed(1)}k` : fmtN(n));
const ddmm = (day: string) => `${day.slice(8, 10)}/${day.slice(5, 7)}`;

/** Detections per day: area + line with values and dates (labels thinned so they never collide). */
export function DayChart({ points, label }: { points: { day: string; count: number }[]; label: string }) {
  const [ref, w] = useWidth<HTMLDivElement>();
  const h = 210;
  const pad = { l: 42, r: 18, t: 24, b: 26 };
  const ok = points.length > 0 && w > 50;
  const { hi, ticks } = niceScale(ok ? Math.max(...points.map(p => p.count)) : 1);
  const step = (w - pad.l - pad.r) / Math.max(1, points.length - 1);
  const x = (i: number) => pad.l + i * step;
  const y = (v: number) => pad.t + (h - pad.t - pad.b) * (1 - v / hi);
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(p.count).toFixed(1)}`).join('');
  const last = points.length - 1;
  const valEvery = step >= 56 ? 1 : step >= 26 ? 2 : 3;
  const dateEvery = Math.max(1, Math.ceil(38 / step));
  return (
    <div ref={ref} className="h-[210px] w-full">
      {ok && <svg width={w} height={h} role="img" aria-label={label}>
        {ticks.map(t => <g key={t}>
          <line x1={pad.l} x2={w - pad.r} y1={y(t)} y2={y(t)} className="stroke-border/60" />
          <text x={pad.l - 8} y={y(t) + 3.5} textAnchor="end" className="fill-muted text-[10px]">{axisN(t)}</text></g>)}
        <path d={`${line}L${x(last).toFixed(1)},${h - pad.b}L${pad.l},${h - pad.b}Z`} className="fill-primary/15" />
        <path d={line} className="fill-none stroke-primary" strokeWidth={2} strokeLinejoin="round" />
        {points.map((p, i) => (
          <g key={p.day}>
            <title>{`${ddmm(p.day)}/${p.day.slice(0, 4)}: ${fmtN(p.count)} detections`}</title>
            <circle cx={x(i)} cy={y(p.count)} r={i === last ? 5 : 3.5} className={cn('stroke-panel', i === last ? 'fill-primary-text' : 'fill-primary')} strokeWidth={2} />
            {(last - i) % valEvery === 0 && <text x={x(i)} y={y(p.count) - 10} textAnchor={i === last ? 'end' : 'middle'} className="fill-fg text-[10.5px] font-semibold">{fmtN(p.count)}</text>}
            {(last - i) % dateEvery === 0 && <text x={x(i)} y={h - 8} textAnchor={i === last ? 'end' : 'middle'} className="fill-muted text-[10px]">{ddmm(p.day)}</text>}
          </g>
        ))}
      </svg>}
    </div>
  );
}
