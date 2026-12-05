// Incident report from a RevealX detection: one model, rendered as HTML (screen and print-to-PDF), Markdown and plain text.
// Internal ops reports: "Confidential: internal use only", the reference and page numbers on every printed page.
// Printed from a hidden iframe with its own stylesheet (print theme, white A4).
import { createStore } from '@/lib/store';
import { fmtLocal, docRef } from '@/lib/format';
import { cap1, partName, playbookFor, plainMarkdown, propLabel, propValue, shownProps, getSettings, type DetectionDetail } from '@/lib/ndr';
import { TYPE_LABEL, type IntelResult } from '@/lib/intel';

export type ReportFields = { analyst: string; ticket: string; severity: string; verdict: string; status: string; action: string; notes: string };
export const reportStore = createStore<{ det: DetectionDetail | null; intel: IntelResult[]; loading: boolean; iocs: string; detInput: string; fields: ReportFields }>({
  det: null, intel: [], loading: false, iocs: '', detInput: '',
  fields: { analyst: getSettings().name, ticket: '', severity: 'auto', verdict: 'Under investigation', status: 'Open', action: 'None yet', notes: '' },
});

/** From the IOC Lookup page ("Generate Report"): a threat intel report for that indicator, no detection. */
export function openReportFor(r: IntelResult) {
  reportStore.set({ det: null, loading: false, intel: [r], detInput: '', iocs: r.ioc });
  location.hash = '#/reports';
}

// Auto severity: the RevealX risk band, raised one step when threat intel calls an indicator malicious.
function autoSeverity(d: DetectionDetail | null, intel: IntelResult[]) {
  const mal = intel.some(r => r.verdict.label === 'Malicious');
  const base = !d ? (mal ? 'High' : 'Medium') : (d.risk ?? 0) >= 80 ? 'High' : (d.risk ?? 0) >= 31 ? 'Medium' : 'Low';
  if (!mal) return base;
  return ({ Low: 'Medium', Medium: 'High', High: 'Critical' } as Record<string, string>)[base] || base;
}

function intelSentence(intel: IntelResult[]) {
  if (!intel.length) return '';
  const mal = intel.filter(r => r.verdict.label === 'Malicious').map(r => r.ioc);
  const sus = intel.filter(r => r.verdict.label === 'Suspicious').map(r => r.ioc);
  if (mal.length) return `Threat intelligence flags ${mal.join(', ')} as malicious${sus.length ? ` and ${sus.join(', ')} as suspicious` : ''}.`;
  if (sus.length) return `Threat intelligence flags ${sus.join(', ')} as suspicious; no source calls them malicious.`;
  return `None of the ${intel.length} public indicator(s) checked is flagged by threat intelligence sources.`;
}

function recommendations(d: DetectionDetail | null, intel: IntelResult[], verdict: string) {
  const out: string[] = [];
  const mal = intel.filter(r => ['Malicious', 'Suspicious'].includes(r.verdict.label));
  if (mal.length) out.push(`Block ${mal.map(r => r.ioc).join(', ')} on the perimeter firewall, proxy and DNS; search firewall / proxy logs for other internal hosts contacting them.`);
  if (d) out.push(...playbookFor(d));
  if (verdict === 'True positive') out.push('Contain the affected host(s) (EDR network isolation) until the investigation is complete, and reset credentials used on them.');
  if (verdict === 'False positive' || verdict === 'Benign true positive') out.push('Close the detection in RevealX with the matching resolution and tune it (exclusion / tuning rule) so the same benign activity does not alert again.');
  if (d && !d.ticketId) out.push('Record the ticket number on the detection in RevealX, so the console and the ticket stay linked.');
  return [...new Set(out)];
}

type Rows = string[][];
export type ReportModel = {
  ref: string; title: string; docType: string; analyst: string; ticket: string; generated: string; severity: string; verdict: string; status: string; action: string; notes: string;
  intel: IntelResult[]; summary: string; details?: Rows; description?: string; participants?: Rows; mitre?: Rows; related?: Rows; properties?: Rows; recommendations: string[];
};

export function reportModel(det: DetectionDetail | null, intel: IntelResult[], f: ReportFields): ReportModel {
  const d = det;
  const m: ReportModel = {
    ref: docRef('IR', d?.id), title: d ? d.title : intel.length ? `Threat intelligence: ${intel.map(r => r.ioc).join(', ')}` : 'Network incident report',
    docType: d ? 'Network Incident Report' : 'Threat Intelligence Report',
    analyst: f.analyst.trim() || getSettings().name, ticket: f.ticket.trim(), generated: new Date().toISOString(),
    severity: f.severity === 'auto' ? autoSeverity(d, intel) : f.severity, verdict: f.verdict, status: f.status, action: f.action, notes: f.notes.trim(), intel,
    summary: '', recommendations: recommendations(d, intel, f.verdict),
  };
  if (d) {
    const who = (l: { name: string; ip?: string }[]) => l.map(partName).join(', ');
    m.summary = [
      `On ${fmtLocal(d.start)} WIB ExtraHop RevealX raised "${d.title}"${d.typeName !== d.title ? ` (${d.typeName})` : ''} with risk score ${d.risk ?? 'n/a'} (${d.band}).`,
      d.offenders.length ? `Offender: ${who(d.offenders)}.` : '', d.victims.length ? `Victim: ${who(d.victims)}.` : '',
      d.tactics.length ? `The activity maps to MITRE ATT&CK ${d.tactics.map(t => `${t.name} (${t.id})`).join(', ')}.` : '',
      d.related.length ? `The same participants appear in ${d.related.length}${d.related.length >= 25 ? '+' : ''} other detection(s) in the last 30 days.` : '',
      intelSentence(intel), `RevealX status: ${d.statusLabel}${d.assignee ? `, assigned to ${d.assignee}` : ''}.`,
    ].filter(Boolean).join(' ');
    m.details = [
      ['Detection', d.title], ['Type', d.typeName !== d.title ? d.typeName : ''], ['Detection ID', String(d.id)], ['Risk score', `${d.risk ?? '-'} (${d.band})`],
      ['Attack stage', d.categoryLabels.join(', ')], ['Start', fmtLocal(d.start)], ['End', fmtLocal(d.end)],
      ['RevealX status', `${d.statusLabel}${d.resolution ? ` (${d.resolution.replace(/_/g, ' ')})` : ''}`], ['Assignee', d.assignee], ['RevealX ticket', d.ticketId], ['URL', d.link],
    ].filter(([, v]) => v);
    m.description = plainMarkdown(d.description);
    m.participants = d.participants.map(p => [cap1(p.role), p.name + (p.external ? ' (external)' : '') + (p.critical ? ' (critical)' : ''), [p.ip, p.mac].filter(Boolean).join(' / '), p.deviceRole || (p.kind === 'ipaddr' ? 'IP address' : ''), p.vendor]);
    m.mitre = [...d.tactics.map(t => ['Tactic', t.id, t.name]), ...d.techniques.map(t => ['Technique', t.id, t.name])];
    m.related = d.related.slice(0, 10).map(r => [String(r.id), r.title, String(r.risk ?? ''), r.statusLabel, fmtLocal(r.start)]);
    m.properties = shownProps(d.properties).map(([k, v]) => [propLabel(k), propValue(v)]);
  } else {
    m.summary = intel.length ? intelSentence(intel) : 'Load a RevealX detection or enter indicators to build the report.';
  }
  return m;
}

const reportMeta = (m: ReportModel) => [['Reference', m.ref], ['Prepared by', m.analyst], ['Ticket', m.ticket], ['Generated', fmtLocal(m.generated)], ['Times', 'WIB, UTC+7']].filter(([, v]) => v);
const intelRows = (m: ReportModel) => m.intel.map(r => [r.ioc, TYPE_LABEL[r.type] || r.type, r.verdict.label, `${r.verdict.flagged}/${r.verdict.checked}`, r.verdict.family || '']);
const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));
export const reportBaseName = (m: ReportModel) => `${m.ref} ${m.title}`.replace(/[\\/:*?"<>|]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);

/** The report body as HTML (classes styled by the screen container and by PRINT_CSS). */
export function renderHtml(m: ReportModel, origin = '') {
  const kvTable = (rows: Rows) => `<table class="kv">${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${/^https?:\/\//.test(v) ? `<a href="${esc(v)}" target="_blank" rel="noopener">Open in RevealX</a>` : esc(v)}</td></tr>`).join('')}</table>`;
  const table = (head: string[], rows: Rows) => `<div class="scroll"><table><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr>${rows.map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</table></div>`;
  return `
    <div class="brand"><img src="${origin}/assets/logo.svg" alt="" onerror="this.remove()"><span>Alkern NDR<br><small>${esc(m.docType)}</small></span></div>
    <h1>${esc(m.title)}</h1>
    <div class="meta">${esc(reportMeta(m).map(([k, v]) => `${k}: ${v}`).join(' · '))}</div>
    <h2>Summary</h2>
    <table class="kv">
      <tr><th>Severity</th><td><span class="sev sev-${esc(m.severity.toLowerCase())}">${esc(m.severity)}</span></td></tr>
      <tr><th>Verdict</th><td>${esc(m.verdict)}</td></tr><tr><th>Status</th><td>${esc(m.status)}</td></tr><tr><th>Action taken</th><td>${esc(m.action)}</td></tr>
    </table>
    <p>${esc(m.summary)}</p>
    ${m.details ? `<h2>Detection</h2>${kvTable(m.details)}` : ''}
    ${m.description ? `<h2>What RevealX observed</h2><p class="pre">${esc(m.description)}</p>` : ''}
    ${m.participants?.length ? `<h2>Participants</h2>${table(['Role', 'Device / host', 'IP / MAC', 'Device role', 'Vendor'], m.participants)}` : ''}
    ${m.mitre?.length ? `<h2>MITRE ATT&amp;CK</h2>${table(['Kind', 'ID', 'Name'], m.mitre)}` : ''}
    ${m.intel.length ? `<h2>Threat intelligence</h2>${table(['Indicator', 'Type', 'Verdict', 'Sources flagging', 'Family'], intelRows(m))}` : ''}
    ${m.related?.length ? `<h2>Related detections (last 30 days)</h2>${table(['ID', 'Detection', 'Risk', 'Status', 'Start'], m.related)}` : ''}
    ${m.properties?.length ? `<h2>Detection properties</h2>${kvTable(m.properties)}` : ''}
    ${m.notes ? `<h2>Analyst notes</h2><p class="pre">${esc(m.notes)}</p>` : ''}
    <h2>Recommendations</h2><ul>${m.recommendations.map(r => `<li>${esc(r)}</li>`).join('')}</ul>
    <p class="foot">Prepared with Alkern NDR from ExtraHop RevealX data${m.intel.length ? ' and public threat intelligence sources' : ''}.</p>`;
}

export function renderMarkdown(m: ReportModel) {
  const cell = (s: unknown) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const table = (head: string[], rows: Rows) => [`| ${head.join(' | ')} |`, `| ${head.map(() => '---').join(' | ')} |`, ...rows.map(r => `| ${r.map(cell).join(' | ')} |`)].join('\n');
  const out = [`# ${m.title}`, '', `*${m.docType}*  `, reportMeta(m).map(([k, v]) => `**${k}:** ${v}`).join('  \n'), '',
    '## Summary', '', table(['Field', 'Value'], [['Severity', m.severity], ['Verdict', m.verdict], ['Status', m.status], ['Action taken', m.action]]), '', m.summary];
  if (m.details) out.push('', '## Detection', '', table(['Field', 'Value'], m.details));
  if (m.description) out.push('', '## What RevealX observed', '', m.description);
  if (m.participants?.length) out.push('', '## Participants', '', table(['Role', 'Device / host', 'IP / MAC', 'Device role', 'Vendor'], m.participants));
  if (m.mitre?.length) out.push('', '## MITRE ATT&CK', '', table(['Kind', 'ID', 'Name'], m.mitre));
  if (m.intel.length) out.push('', '## Threat intelligence', '', table(['Indicator', 'Type', 'Verdict', 'Sources flagging', 'Family'], intelRows(m)));
  if (m.related?.length) out.push('', '## Related detections (last 30 days)', '', table(['ID', 'Detection', 'Risk', 'Status', 'Start'], m.related));
  if (m.properties?.length) out.push('', '## Detection properties', '', table(['Property', 'Value'], m.properties));
  if (m.notes) out.push('', '## Analyst notes', '', m.notes);
  out.push('', '## Recommendations', '', ...m.recommendations.map(r => `- ${r}`), '', '_Prepared with Alkern NDR._');
  return out.join('\n');
}

export function renderText(m: ReportModel) {
  const kv = (rows: Rows) => rows.map(([k, v]) => `  ${k}: ${v}`).join('\n');
  const out = [m.title.toUpperCase(), m.docType, reportMeta(m).map(([k, v]) => `${k}: ${v}`).join(' | '), '',
    'SUMMARY', kv([['Severity', m.severity], ['Verdict', m.verdict], ['Status', m.status], ['Action taken', m.action]]), '', m.summary];
  if (m.details) out.push('', 'DETECTION', kv(m.details));
  if (m.description) out.push('', 'WHAT REVEALX OBSERVED', m.description);
  if (m.participants?.length) out.push('', 'PARTICIPANTS', ...m.participants.map(p => `  - ${p[0]}: ${p[1]}${p[2] ? ` [${p[2]}]` : ''}${p[3] ? `, ${p[3]}` : ''}`));
  if (m.mitre?.length) out.push('', 'MITRE ATT&CK', ...m.mitre.map(t => `  - ${t[1]} ${t[2]} (${t[0].toLowerCase()})`));
  if (m.intel.length) out.push('', 'THREAT INTELLIGENCE', ...intelRows(m).map(r => `  - ${r[0]} (${r[1]}): ${r[2]}, ${r[3]} sources${r[4] ? `, ${r[4]}` : ''}`));
  if (m.related?.length) out.push('', 'RELATED DETECTIONS (30 DAYS)', ...m.related.map(r => `  - #${r[0]} ${r[1]} (risk ${r[2]}, ${r[3]})`));
  if (m.notes) out.push('', 'ANALYST NOTES', m.notes);
  out.push('', 'RECOMMENDATIONS', ...m.recommendations.map((r, i) => `  ${i + 1}. ${r}`), '', 'Prepared with Alkern NDR');
  return out.join('\n');
}

// ---------- Print ----------
// Print palette (white paper): CSS named colors only, as index.css @media print (no hex in web/src, test/style.test.js).
const PRINT: Record<string, string> = {
  text: 'black', muted: 'dimgray', faint: 'gray', border: 'gainsboro', 'border-strong': 'silver', panel: 'whitesmoke', accent: 'navy', brand: 'darkblue',
  critical: 'firebrick', 'critical-soft': 'mistyrose', high: 'sienna', 'high-soft': 'seashell', medium: 'darkgoldenrod', 'medium-soft': 'cornsilk', low: 'steelblue', 'low-soft': 'aliceblue',
};
const PRINT_CSS = `
  :root { ${Object.entries(PRINT).map(([k, v]) => `--p-${k}: ${v};`).join(' ')} }
  * { box-sizing: border-box; }
  html, body { margin: 0; }
  body { color: var(--p-text); font: 10pt/1.45 "Segoe UI", system-ui, sans-serif; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .brand { position: relative; overflow: hidden; display: flex; align-items: center; justify-content: space-between; gap: 16px; padding: 14px 16px 12px; border: 1px solid var(--p-border); border-radius: 8px; }
  .brand::before { content: ""; position: absolute; inset: 0 0 auto; height: 4px; background: var(--p-accent); }
  .brand img { height: 34px; }
  .brand span { color: var(--p-brand); font-weight: 700; text-align: right; line-height: 1.3; }
  .brand small { color: var(--p-muted); font-weight: 500; }
  h1 { margin: 16px 0 2px; font-size: 17pt; letter-spacing: -.01em; }
  .meta { color: var(--p-muted); font-size: 9pt; }
  h2 { margin: 18px 0 8px; padding-bottom: 5px; border-bottom: 2px solid var(--p-brand); font-size: 12pt; break-after: avoid; }
  p { margin: 8px 0; }
  .pre { white-space: pre-wrap; }
  table { width: 100%; border-collapse: collapse; font-size: 8.5pt; }
  th { padding: 5px 6px; background: var(--p-panel); color: var(--p-muted); font-weight: 600; text-align: left; border-bottom: 1px solid var(--p-border-strong); }
  td { padding: 4px 6px; border-bottom: 1px solid var(--p-border); vertical-align: top; overflow-wrap: anywhere; }
  table.kv th { width: 24%; background: none; border-bottom: 1px solid var(--p-border); font-weight: 500; }
  tr { break-inside: avoid; }
  a { color: var(--p-accent); }
  ul { margin: 6px 0; padding-left: 18px; } li { margin: 3px 0; }
  .sev { display: inline-block; padding: 1px 8px; border-radius: 99px; font-weight: 700; font-size: 8.5pt; }
  .sev-critical { color: var(--p-critical); background: var(--p-critical-soft); } .sev-high { color: var(--p-high); background: var(--p-high-soft); }
  .sev-medium { color: var(--p-medium); background: var(--p-medium-soft); } .sev-low { color: var(--p-low); background: var(--p-low-soft); }
  .foot { margin-top: 18px; padding-top: 8px; border-top: 1px solid var(--p-border); color: var(--p-faint); font-size: 8pt; }
`;
// Page box: confidentiality label and reference bottom left, "Page x of y" bottom right (margin boxes do not inherit :root variables).
function printPageCss(ref: string, label = 'Confidential: internal use only') {
  const box = `font: 7.5pt "Segoe UI", sans-serif; color: ${PRINT.faint};`;
  const clean = (s: string) => String(s).replace(/["\\]/g, '');
  return `@page { size: A4 portrait; margin: 12mm 14mm 14mm;
    @bottom-left { content: "${clean(label)}${ref ? ` · ${clean(ref)}` : ''}"; ${box} }
    @bottom-right { content: "Page " counter(page) " of " counter(pages); ${box} } }`;
}

/** Print through a hidden iframe so the app page itself is untouched; the PDF file name is the report name. */
export function printReport(m: ReportModel) {
  const title = reportBaseName(m);
  const f = document.createElement('iframe');
  f.style.cssText = 'position:fixed;right:0;bottom:0;width:0;height:0;border:0;visibility:hidden';
  f.srcdoc = `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title><style>${PRINT_CSS} ${printPageCss(m.ref)}</style></head><body>${renderHtml(m, location.origin)}</body></html>`;
  f.onload = async () => {
    const imgs = [...f.contentDocument!.images];
    await Promise.all(imgs.map(i => (i.complete ? null : new Promise(r => { i.onload = i.onerror = r; }))));
    const old = document.title;
    document.title = title;
    f.contentWindow!.focus();
    f.contentWindow!.print();
    document.title = old;
    setTimeout(() => f.remove(), 1000);
  };
  document.body.appendChild(f);
}
