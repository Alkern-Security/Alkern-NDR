'use strict';
// Pure helpers only: no request reaches RevealX or a threat intel source.
const test = require('node:test');
const assert = require('node:assert');
process.env.EH_URL = 'https://eh.test';
const eh = require('../extrahop.js');

const det = (over = {}) => ({
  id: 7, title: 'New Outbound SSH Connection', type: 'ssh_outbound', risk_score: 41, start_time: Date.UTC(2026, 9, 14, 3), update_time: Date.UTC(2026, 9, 14, 4),
  categories: ['sec', 'sec.attack', 'sec.command'], status: null,
  mitre_tactics: [{ id: 'TA0011', name: 'Command and Control' }], mitre_techniques: [{ id: 'T1571', name: 'Non-Standard Port' }],
  participants: [
    { role: 'offender', object_type: 'device', object_id: 11, id: 1 },
    { role: 'victim', object_type: 'ipaddr', object_id: 20, object_value: '198.51.100.5', external: true, id: 2 },
    { role: 'victim', object_type: 'ipaddr', object_id: 21, object_value: '198.51.100.5', external: true, id: 3 },
  ],
  ...over,
});

test('read-only guard: GET and search POSTs pass, everything else is blocked', () => {
  assert.doesNotThrow(() => eh.assertReadOnly('GET', '/detections/1'));
  assert.doesNotThrow(() => eh.assertReadOnly('POST', '/detections/search'));
  assert.doesNotThrow(() => eh.assertReadOnly('POST', '/devices/search'));
  for (const [m, p] of [['PATCH', '/detections/1'], ['POST', '/watchlist/devices'], ['POST', '/tags'], ['DELETE', '/devices/1'], ['PUT', '/detections/1']]) {
    assert.throws(() => eh.assertReadOnly(m, p), /read-only/);
  }
});

test('RevealX 360 console link drops the ".api" host part', () => {
  assert.strictEqual(eh.uiBase('https://acme.api.cloud.extrahop.com', ''), 'https://acme.cloud.extrahop.com');
  assert.strictEqual(eh.uiBase('https://192.0.2.10', ''), 'https://192.0.2.10');
  assert.strictEqual(eh.uiBase('https://acme.api.cloud.extrahop.com', 'https://override'), 'https://override');
});

test('partial IPs become CIDR for the ipaddr field', () => {
  assert.strictEqual(eh.ipOperand('10.9'), '10.9.0.0/16');
  assert.strictEqual(eh.ipOperand('10.9.4'), '10.9.4.0/24');
  assert.strictEqual(eh.ipOperand('10.9.4.7'), '10.9.4.7');
  assert.strictEqual(eh.ipOperand('10.0.0.0/8'), '10.0.0.0/8');
  assert.strictEqual(eh.ipOperand('999.1'), '');
  assert.strictEqual(eh.ipOperand('printer'), '');
});

test('detection summary: stages, duplicate participants, device names, end time', () => {
  const devs = new Map([[11, { name: 'HOST-01', ip: '192.0.2.10', critical: false }]]);
  const s = eh.detectionSummary(det(), devs, new Map());
  assert.deepStrictEqual(s.categoryLabels, ['Command & control']);
  assert.strictEqual(s.offenders[0].name, 'HOST-01');
  assert.strictEqual(s.victims.length, 1, 'the same victim listed twice is shown once');
  assert.strictEqual(s.band, 'Medium');
  assert.strictEqual(s.statusLabel, 'Open');
  assert.ok(s.end, 'update_time stands in for the missing end_time');
  assert.deepStrictEqual(eh.detectionSummary(det({ categories: ['sec', 'sec.attack'] }), devs, new Map()).categoryLabels, ['Attack']);
});

test('risk bands follow the RevealX console', () => {
  assert.strictEqual(eh.riskBand(80), 'High');
  assert.strictEqual(eh.riskBand(79), 'Medium');
  assert.strictEqual(eh.riskBand(31), 'Medium');
  assert.strictEqual(eh.riskBand(30), 'Low');
  assert.strictEqual(eh.riskBand(null), 'None');
});

test('IOCs: only public IPs and domains from participants and properties', () => {
  const raw = det({ properties: { dest: '8.8.8.8', host: 'evil.example.com', internal: '10.9.4.8', list: ['1.1.1.1:443'] } });
  const iocs = eh.detectionIocs(raw, eh.detectionSummary(raw, new Map(), new Map()));
  assert.deepStrictEqual(iocs.sort(), ['1.1.1.1', '198.51.100.5', '8.8.8.8', 'evil.example.com'].sort());
});

test('dashboard: counts, attack chain, daily trend and top entities', () => {
  const now = Date.UTC(2026, 9, 14, 6);
  const list = [
    det({ start_time: now - 3600e3 }),
    det({ id: 8, risk_score: 90, categories: ['sec', 'sec.lateral'], start_time: now - 86400e3, status: 'closed' }),
    det({ id: 9, categories: ['perf', 'perf.auth'], participants: [] }),
  ];
  const d = eh.buildDashboard(list, 7, new Map(), new Map(), now);
  assert.strictEqual(d.total, 2);
  assert.strictEqual(d.ops, 1);
  assert.strictEqual(d.open, 1);
  assert.strictEqual(d.high, 1);
  assert.strictEqual(d.highOpen, 0);
  assert.strictEqual(d.trend.length, 7);
  assert.strictEqual(d.trend.reduce((s, p) => s + p.count, 0), 2);
  assert.strictEqual(d.chain.find(c => c.id === 'sec.command').count, 1);
  assert.strictEqual(d.chain.find(c => c.id === 'sec.lateral').count, 1);
  assert.strictEqual(d.topOffenders[0].count, 2);
  assert.strictEqual(d.external, 0);
});

test('detection filters', () => {
  const list = [det(), det({ id: 8, risk_score: 85, status: 'closed' }), det({ id: 9, categories: ['perf'] })];
  const f = q => eh.filterDetections(list, new URLSearchParams(q)).map(d => d.id);
  assert.deepStrictEqual(f(''), [7, 8]);
  assert.deepStrictEqual(f('scope=all'), [7, 8, 9]);
  assert.deepStrictEqual(f('status=open'), [7]);
  assert.deepStrictEqual(f('risk=80'), [8]);
  assert.deepStrictEqual(f('device=11'), [7, 8]);
  assert.deepStrictEqual(f('device=20'), [], 'an IP participant id is not a device id');
  assert.deepStrictEqual(f('tactic=TA0011'), [7, 8]);
});

test('console-relative links in descriptions become absolute', () => {
  const md = eh.fixLinks('[PC-1](#/metrics/devices/abc.123/overview) sent data');
  assert.match(md, /\]\(https:\/\/[^)]+\/extrahop\/#\/metrics\/devices\/abc\.123\/overview\)/);
});

test('device roles keep their acronyms', () => {
  assert.strictEqual(eh.roleLabel('nat_gateway'), 'NAT gateway');
  assert.strictEqual(eh.roleLabel('pc'), 'PC');
  assert.strictEqual(eh.roleLabel('vpn_client'), 'VPN client');
  assert.strictEqual(eh.roleLabel('domain_controller'), 'Domain controller');
  const d = eh.deviceSummary({ id: 1, role: 'db_server' });
  assert.strictEqual(d.role, 'DB server');
  assert.strictEqual(d.roleId, 'db_server');
});
