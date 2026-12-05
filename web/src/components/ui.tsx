// Base components (shadcn style, tokens from index.css),
// plus the NDR badges (risk, status, verdict) and small helpers.
import * as React from 'react';
import * as D from '@radix-ui/react-dialog';
import { X, Copy, KeyRound, AlertTriangle } from 'lucide-react';
import { cn } from '@/lib/utils';
import { copyText } from '@/lib/toast';
import { partName, type Participant } from '@/lib/ndr';

const BTN = {
  default: 'bg-primary text-primary-fg hover:bg-primary/90',
  outline: 'border border-border bg-surface text-fg-2 hover:bg-elevated hover:text-fg',
  ghost: 'text-fg-2 hover:bg-elevated hover:text-fg',
  danger: 'border border-critical/50 bg-surface text-critical-text hover:bg-critical/10',
};
export type ButtonProps = React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: keyof typeof BTN; size?: 'sm' | 'default' };
export const Button = ({ variant = 'outline', size = 'sm', className, ...p }: ButtonProps) =>
  <button type="button" className={cn('inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0',
    size === 'sm' ? 'h-7 px-2.5 text-xs' : 'h-8 px-3 text-[13px]', BTN[variant], className)} {...p} />;

export const LinkButton = ({ className, variant = 'outline', ...p }: React.AnchorHTMLAttributes<HTMLAnchorElement> & { variant?: 'outline' | 'default' | 'ghost' }) =>
  <a className={cn('inline-flex h-7 items-center gap-1.5 whitespace-nowrap rounded px-2.5 text-xs font-medium [&_svg]:size-4 [&_svg]:shrink-0',
    variant === 'default' ? 'bg-primary text-primary-fg hover:bg-primary/90' : variant === 'ghost' ? 'text-fg-2 hover:bg-elevated hover:text-fg' : 'border border-border bg-surface text-fg-2 hover:bg-elevated hover:text-fg', className)} {...p} />;

export const Card = ({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) =>
  <div className={cn('rounded-lg border border-border/70 bg-panel', className)} {...p} />;
export const CardTitle = ({ title, sub, right, icon: Icon }: { title: React.ReactNode; sub?: React.ReactNode; right?: React.ReactNode; icon?: React.ComponentType<{ className?: string }> }) => (
  <div className="flex items-start gap-3 px-4 pt-3.5">
    <div className="min-w-0 flex-1"><h3 className="flex items-center gap-2 text-[13px] font-semibold text-fg">{Icon && <Icon className="size-4 text-muted" />}{title}</h3>{sub && <p className="mt-0.5 text-2xs text-muted">{sub}</p>}</div>{right}
  </div>
);

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(({ className, ...p }, ref) =>
  <input ref={ref} className={cn('h-8 w-full rounded border border-border bg-surface px-2.5 text-[13px] text-fg placeholder:text-muted focus:border-primary focus:outline-none', className)} {...p} />);
Input.displayName = 'Input';
export const Textarea = ({ className, ...p }: React.TextareaHTMLAttributes<HTMLTextAreaElement>) =>
  <textarea className={cn('w-full rounded border border-border bg-surface px-2.5 py-2 text-[13px] text-fg placeholder:text-muted focus:border-primary focus:outline-none', className)} {...p} />;

export function Select<T extends string>({ value, onChange, options, label, disabled, className }: { value: T; onChange: (v: T) => void; options: [T, string][]; label: string; disabled?: boolean; className?: string }) {
  return (
    <select value={value} onChange={e => onChange(e.target.value as T)} aria-label={label} disabled={disabled}
      className={cn('h-8 rounded border border-border bg-surface px-2 text-[13px] text-fg-2 focus:border-primary focus:outline-none disabled:opacity-50', className)}>
      {options.map(([v, l]) => <option key={v} value={v} className="bg-surface text-fg">{l}</option>)}
    </select>
  );
}
/** Label above a form control. */
export const Field = ({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) =>
  <label className={cn('block space-y-1', className)}><span className="text-2xs font-medium text-muted">{label}</span>{children}</label>;

export const Toolbar = ({ children }: { children: React.ReactNode }) => <div className="flex flex-wrap items-center gap-2 px-4 pt-3.5">{children}</div>;
export const Meta = ({ children }: { children: React.ReactNode }) => <p className="px-4 pt-2 text-2xs text-muted">{children}</p>;
export const Skeleton = ({ className }: { className?: string }) => <div className={cn('loading animate-pulse rounded bg-elevated/70', className)} />;
/** Pending content: the screenshot script waits until no .loading is left. */
export const Loading = ({ text, className }: { text: string; className?: string }) =>
  <div className={cn('loading flex items-center gap-2.5 px-4 py-4 text-xs text-muted', className)}><span className="size-3.5 animate-spin rounded-full border-2 border-border-strong border-t-primary" />{text}</div>;
export const ErrorNote = ({ error }: { error: unknown }) =>
  <div className="m-4 flex items-start gap-2 rounded border border-critical/40 bg-critical/10 px-3 py-2 text-xs text-critical-text"><AlertTriangle className="mt-px size-3.5 shrink-0" />{error instanceof Error ? error.message : String(error)}</div>;
export const Empty = ({ children }: { children: React.ReactNode }) => <p className="px-4 pb-4 pt-2 text-xs text-muted">{children}</p>;

// Tones: severity / state colors only. bad = malicious / high risk, warn = suspicious / open, good = benign / closed, info = neutral highlight.
const TONE = { good: 'bg-healthy/15 text-healthy', bad: 'bg-critical/15 text-critical-text', high: 'bg-high/15 text-high', warn: 'bg-medium/15 text-medium', low: 'bg-low/15 text-low-text', info: 'bg-primary/20 text-primary-text', neutral: 'bg-elevated text-fg-2' } as const;
export type Tone = keyof typeof TONE;
export const Pill = ({ tone = 'neutral', className, children, title }: { tone?: Tone; className?: string; children: React.ReactNode; title?: string }) =>
  <span title={title} className={cn('inline-flex items-center whitespace-nowrap rounded px-1.5 py-0.5 text-2xs font-semibold tracking-wide', TONE[tone], className)}>{children}</span>;
export const TEXT: Record<Tone, string> = { good: 'text-healthy', bad: 'text-critical-text', high: 'text-high', warn: 'text-medium', low: 'text-low-text', info: 'text-primary-text', neutral: 'text-fg-2' };
export const Tag = ({ children, className, title }: { children: React.ReactNode; className?: string; title?: string }) =>
  <span title={title} className={cn('inline-flex whitespace-nowrap rounded border border-border bg-surface px-1.5 py-px text-2xs text-fg-2', className)}>{children}</span>;
export const Sub = ({ children, className }: { children: React.ReactNode; className?: string }) => <div className={cn('text-2xs text-muted', className)}>{children}</div>;
export const PageHead = ({ title, sub, right }: { title: string; sub: string; right?: React.ReactNode }) =>
  <div className="flex flex-wrap items-end gap-3"><div className="min-w-0 flex-1"><h1 className="text-[20px] font-semibold">{title}</h1><p className="mt-0.5 text-xs text-muted">{sub}</p></div>{right}</div>;

// RevealX risk: 80+ high, 31–79 medium, 1–30 low (as in the console).
const RISK: Record<string, Tone> = { High: 'bad', Medium: 'high', Low: 'low', None: 'neutral' };
export const RiskBadge = ({ risk, band }: { risk: number | null; band: string }) =>
  <Pill tone={RISK[band] ?? 'neutral'} className="min-w-[34px] justify-center tabular-nums" title={`Risk score ${risk ?? '-'} (${band})`}>{risk ?? '-'}</Pill>;
const STATUS: Record<string, Tone> = { New: 'warn', Open: 'warn', 'In progress': 'info', Acknowledged: 'info', Closed: 'good' };
export const StatusBadge = ({ label }: { label: string }) => <Pill tone={STATUS[label] ?? 'neutral'}>{label}</Pill>;
export const VERDICT_TONE: Record<string, Tone> = { Malicious: 'bad', Suspicious: 'warn', 'No detections': 'good', Unknown: 'neutral', 'Not checked': 'neutral' };
export const VerdictBadge = ({ label }: { label: string }) => <Pill tone={VERDICT_TONE[label] ?? 'neutral'}>{label}</Pill>;
export const RoleBadge = ({ role }: { role: string }) => <Pill tone={role === 'offender' ? 'bad' : role === 'victim' ? 'warn' : 'neutral'}>{role ? role[0].toUpperCase() + role.slice(1) : '-'}</Pill>;

export const CopyButton = ({ value, title = 'Copy' }: { value: string; title?: string }) =>
  <button type="button" title={title} aria-label={title} onClick={e => { e.stopPropagation(); e.preventDefault(); copyText(value); }}
    className="ml-1 inline-flex rounded p-0.5 align-middle text-muted hover:bg-elevated hover:text-fg"><Copy className="size-3.5" /></button>;

/** Two-step confirm built into the button (no browser dialogs). */
export function ConfirmButton({ onConfirm, children, ...p }: Omit<ButtonProps, 'onClick'> & { onConfirm: () => void }) {
  const [armed, setArmed] = React.useState(false);
  React.useEffect(() => { if (!armed) return; const t = setTimeout(() => setArmed(false), 4000); return () => clearTimeout(t); }, [armed]);
  return <Button {...p} onClick={() => { if (armed) { setArmed(false); onConfirm(); } else setArmed(true); }}>{armed ? <><AlertTriangle />Click again to confirm</> : children}</Button>;
}

/** "name (ip), name (ip) +3" */
export const PartList = ({ list, max = 2 }: { list: Participant[]; max?: number }) =>
  list.length ? <span className="break-words">{list.slice(0, max).map(partName).join(', ')}{list.length > max && <span className="text-muted"> +{list.length - max}</span>}</span> : <span className="text-muted">-</span>;

/** Same "connect ExtraHop" card on every NDR page when .env has no credential. */
export const SetupCard = () => (
  <Card className="flex flex-col items-center px-6 py-10 text-center">
    <KeyRound className="size-8 text-muted" />
    <h3 className="mt-3 text-[15px] font-semibold">Connect ExtraHop</h3>
    <p className="mt-1 max-w-xl text-xs text-fg-2">Add <code className="font-mono">EH_URL</code> and <code className="font-mono">EH_API_KEY</code> (self-managed) or <code className="font-mono">EH_CLIENT_ID</code> / <code className="font-mono">EH_CLIENT_SECRET</code> (RevealX 360) to the <code className="font-mono">.env</code> file, then restart start.bat.</p>
  </Card>
);

/** Table: sticky header, quiet rules, hover rows. */
export function Table({ head, children, empty, cols, right = [], className }: { head: string[]; children: React.ReactNode; empty?: React.ReactNode | false; cols?: number; right?: number[]; className?: string }) {
  return (
    <div className={cn('mt-3 overflow-x-auto border-t border-border/60', className)}>
      <table className="w-full text-left text-[13px]">
        <thead className="bg-panel-2/60 text-2xs uppercase tracking-wider text-muted">
          <tr>{head.map((h, i) => <th key={h + i} className={cn('whitespace-nowrap px-4 py-2 font-semibold', right.includes(i) && 'text-right')}>{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-border/50 [&_td]:px-4 [&_td]:py-2 [&_td]:align-top">
          {children}
          {empty && <tr><td colSpan={cols ?? head.length} className="text-muted">{empty}</td></tr>}
        </tbody>
      </table>
    </div>
  );
}
/** Class for a clickable table row. */
export const ROW = 'cursor-pointer hover:bg-elevated/50';

/** Label / value grid for drawers and cards; empty values are left out. */
export function KV({ rows }: { rows: [string, React.ReactNode, { copy?: string; mono?: boolean }?][] }) {
  const shown = rows.filter(([, v]) => v !== undefined && v !== null && v !== '');
  if (!shown.length) return null;
  return (
    <dl className="grid grid-cols-[150px_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[13px]">
      {shown.map(([k, v, o]) => <React.Fragment key={k}><dt className="text-muted">{k}</dt><dd className={cn('break-words text-fg', o?.mono && 'font-mono text-xs')}>{v}{o?.copy && <CopyButton value={o.copy} title={`Copy ${k.toLowerCase()}`} />}</dd></React.Fragment>)}
    </dl>
  );
}

export function Sheet({ open, onOpenChange, title, children, z = 'z-50' }: { open: boolean; onOpenChange: (o: boolean) => void; title: string; children: React.ReactNode; z?: string }) {
  return (
    <D.Root open={open} onOpenChange={onOpenChange}>
      <D.Portal>
        <D.Overlay className={cn('fixed inset-0 bg-black/55', z)} />
        <D.Content aria-describedby={undefined} className={cn('fixed inset-y-0 right-0 flex w-[min(820px,100vw)] flex-col border-l border-border bg-panel shadow-2xl outline-none', z)}>
          <D.Title className="sr-only">{title}</D.Title>
          <D.Close className="absolute right-3 top-3 z-10 rounded p-1.5 text-fg-2 hover:bg-elevated hover:text-fg" aria-label="Close (Esc)" title="Close (Esc)"><X className="size-4" /></D.Close>
          {children}
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}
