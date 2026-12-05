'use strict';
// Sync (XDR): RevealX devices against SentinelOne agents (correlate.js), pure parts only. Sample data uses documentation
// addresses (192.0.2.0/24) and made-up names.
const test = require('node:test');
const assert = require('node:assert');
const c = require('../correlate.js');
const s1 = require('../s1.js');

const agent = o => c.agentSummary({ id: o.id, computerName: o.name, isActive: true, lastActiveDate: o.last, networkInterfaces: [{ inet: o.ips, physical: o.mac }] });

test('matched / network only / XDR only, with silent, name and IP-only flags', () => {
  const now = Date.parse('2026-11-28T00:00:00Z');
  const ix = c.buildIndex([
    agent({ id: 'a1', name: 'PC-01', ips: ['192.0.2.10'], mac: 'AA:BB:CC:00:00:01', last: '2026-11-27T10:00:00Z' }),
    agent({ id: 'a2', name: 'PC-02', ips: ['192.0.2.20'], mac: 'AA:BB:CC:00:00:02', last: '2026-11-01T10:00:00Z' }),
    agent({ id: 'a3', name: 'SRV-03', ips: ['192.0.2.30'], mac: '', last: '2026-11-27T10:00:00Z' }),
    agent({ id: 'a4', name: 'WFH-04', ips: ['198.51.100.9'], mac: '', last: '2026-11-27T10:00:00Z' }),
  ]);
  const devs = [
    { id: 1, name: 'old-name', dhcp: 'old-name', dns: 'old-name.corp.example', ip: '192.0.2.10', mac: 'aa:bb:cc:00:00:01', roleId: 'pc' },
    { id: 2, name: 'PC-02', ip: '192.0.2.20', mac: 'aa:bb:cc:00:00:02', roleId: 'pc' },
    { id: 3, name: '192.0.2.30', ip: '192.0.2.30', mac: '', roleId: 'file_server' },
    { id: 4, name: 'printer-1', ip: '192.0.2.40', mac: 'aa:bb:cc:00:00:04', roleId: 'printer' },
    { id: 5, name: 'pc-unknown', ip: '192.0.2.50', mac: 'aa:bb:cc:00:00:05', roleId: 'pc' },
  ];
  const s = c.reconcile(ix, devs, { days: 7, now });
  const row = id => s.rows.find(r => r.device?.id === id);
  assert.deepStrictEqual(row(1).flags, ['name'], 'matched by MAC, hostname differs');
  assert.deepStrictEqual(row(2).flags, ['silent'], 'agent silent through the period, device on the network');
  assert.deepStrictEqual(row(3).flags, ['ip'], 'IP-only match: low confidence, never silent');
  assert.strictEqual(row(4).kind, 'ndr'); assert.strictEqual(row(4).endpoint, false);
  assert.strictEqual(row(5).endpoint, true);
  assert.deepStrictEqual(s.rows.filter(r => r.kind === 's1').map(r => r.agent.id), ['a4']);
  assert.deepStrictEqual([s.matched, s.ndrOnly, s.ndrOnlyEndpoints, s.s1Only, s.silent], [3, 2, 1, 1, 1]);
});

test('a stale DNS (PTR) name never beats the name the device reports; DNS-only matches are weak', () => {
  const ix = c.buildIndex([c.agentSummary({ id: 'a1', computerName: 'LAPTOP-0001', isActive: true, lastActiveDate: '2026-11-01T00:00:00Z', networkInterfaces: [] })]);
  const phone = { id: 1, name: 'phone-guest', dhcp: 'phone-guest', dns: 'laptop-0001.corp.example', ip: '192.0.2.5', mac: 'b2:00:00:00:00:01', roleId: 'mobile_device' };
  assert.strictEqual(c.matchDevice(ix, phone), null, 'phone holding the laptop\'s old lease');
  const anon = { id: 2, name: 'laptop-0001.corp.example', dns: 'laptop-0001.corp.example', ip: '192.0.2.6', mac: '', roleId: 'other' };
  assert.strictEqual(c.matchDevice(ix, anon).by, 'DNS');
  assert.strictEqual(c.matchDevice(ix, { ...anon, netbios: 'LAPTOP-0001' }).by, 'hostname');
  const s = c.reconcile(ix, [anon], { days: 7, now: Date.parse('2026-11-28T00:00:00Z') });
  assert.deepStrictEqual(s.rows[0].flags, ['dns'], 'weak match: never "silent"');
  const vpn = c.reconcile(ix, [{ id: 3, name: 'VPN Client 192.0.2.49', ip: '192.0.2.49', mac: '', roleId: 'vpn_client' }]);
  assert.strictEqual(vpn.ndrOnlyEndpoints, 0, 'VPN pool addresses are not counted as blind spots');
});

test('a device name with no DNS name is its own; RevealX placeholders are not names', () => {
  assert.deepStrictEqual(c.deviceNames({ name: 'pop-os', dns: '' }), { names: ['pop-os'], weak: false });
  assert.strictEqual(c.deviceNames({ name: 'Device 569e6726e46e0000', dns: '' }).weak, true);
  assert.strictEqual(c.deviceNames({ name: 'VPN Client 192.0.2.49', dns: '' }).weak, true);
});

test('SentinelOne client: read-only, agents only, cloud consoles only', async () => {
  assert.deepStrictEqual([...s1.ALLOW], ['agents']);
  await assert.rejects(s1.rest('threats'), /reads only agents/);
  const old = [process.env.NDR_S1_URL, process.env.NDR_S1_TOKEN];
  process.env.NDR_S1_URL = 'https://evil.example.com'; process.env.NDR_S1_TOKEN = 'x';
  assert.strictEqual(s1.configured(), false);
  process.env.NDR_S1_URL = 'https://acme.sentinelone.net';
  assert.strictEqual(s1.configured(), true);
  [process.env.NDR_S1_URL, process.env.NDR_S1_TOKEN] = old;
  if (old[0] === undefined) delete process.env.NDR_S1_URL;
  if (old[1] === undefined) delete process.env.NDR_S1_TOKEN;
});
