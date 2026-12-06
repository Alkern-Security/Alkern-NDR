# Alkern NDR

Network detection workbench for SOC analysts, on top of **ExtraHop RevealX** (read-only). The network sibling of
[Alkern-EDR](https://github.com/alkern-projects/Alkern-EDR): same look and threat intel engine, but the data is network
detections and devices instead of endpoint threats. Runs on localhost; the API keys stay on the server.

![Dashboard: KPIs, attack chain and detections per day](docs/screenshots/dashboard.png)

| Detection drawer | Devices | Sync (XDR) |
| --- | --- | --- |
| [![Detection drawer with participants, triage steps and MITRE ATT&CK](docs/screenshots/detection-drawer.png)](docs/screenshots/detection-drawer.png) | [![Devices with detections, high-risk first](docs/screenshots/devices.png)](docs/screenshots/devices.png) | [![RevealX devices against SentinelOne agents](docs/screenshots/sync.png)](docs/screenshots/sync.png) |

<sub>Screenshots use the built-in demo data (a fictional company network); see [Try it without an appliance](#try-it-without-an-appliance).</sub>

- **Dashboard**: security detections for the last 24 h / 7 / 14 / 30 days: KPI row (detections, open, high risk open,
  victim devices, offenders and how many are external), the **attack chain** (reconnaissance → exploitation → lateral
  movement → command & control → actions on objective → exfiltration; click a stage to filter), detections per day,
  risk and status split, MITRE ATT&CK tactics, top detection types, top victims / offenders, and the open high-risk list.
- **Detections**: filter by kind (security / operations), status, risk, attack stage and period; free-text search
  matches titles, device names, IPs and tickets. CSV export. A row opens the **detection drawer**: what RevealX saw
  (description with console links), participants (offender / victim, device, IP, MAC, role, vendor, external),
  **triage steps** for the attack stage, MITRE tactics and techniques, threat intel on the public IPs / domains in the
  detection (one click), properties, and related detections (same participants, last 30 days).
- **Devices**: search by name, IP (partial IPs like `10.9` work), or MAC; filter by role. **With detections only**
  (default) lists the devices in security detections of the last 30 days, high-risk first. The device drawer shows
  identity, classification and every detection the device was offender or victim in.
- **Sync (XDR)**: every RevealX device active in the last 24 h / 7 / 30 days against every SentinelOne agent
  (read-only): on both, network only (PCs / servers with no agent = blind spots), XDR only, and flags
  per pair: agent silent (on the network, no check-in in the period), XDR threats, name differs (MAC match, other
  hostname), IP-only / DNS-only (low confidence). Match order: MAC, the device's own DHCP / NetBIOS name, then IP; the
  DNS (PTR) name only when the device has no name of its own. CSV export.
- **IOC Lookup / Lookup History**: same as Alkern-EDR (VirusTotal, AbuseIPDB, OTX, abuse.ch, Hybrid Analysis, CIRCL …).
- **Reports**: build a network incident report from a detection ID / URL (or **Report** on any detection): summary
  sentence, detection details, participants, MITRE, threat intel, related detections, properties, analyst notes and
  recommendations (from the attack stage, the intel and your verdict). Copy as text / Markdown, download .md, or
  **Print / PDF** (every page: "Confidential: internal use only", reference and page numbers).
- **Global search** (Ctrl+K or /): devices, detections of the last 30 days and an IOC lookup at once.

## Run

Node 20.12 or newer, no npm packages for the server (the built front end in `public/next/` is committed). Copy `.env.example` to `.env` and fill it in, then run `npm start`
(or double-click `start.bat` on Windows) and open http://localhost:3100. Alkern-EDR uses port 3000, so both can run side by side.

### Try it without an appliance

```sh
DEMO=1 npm start
```

(On Windows: `set DEMO=1` then `npm start`.) Demo mode runs every page on a fictional network, Acme Corp: about a
hundred devices, a month of detections and a SentinelOne agent list. At its centre is one incident you can follow from
the dashboard: a laptop beaconing out, then directory enumeration, lateral movement, DCSync and an upload from the ERP
database. Nothing is contacted: no appliance, no console, no threat intel source, and `.env` is not read. The data is
generated from a fixed seed with dates relative to now, so it looks the same on every start. A **Demo data** badge in
the top bar makes sure a screenshot never passes for a live network. Addresses and names are reserved for
documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, example.com).

## Connect ExtraHop

Copy `.env.example` to `.env` and fill in **one** of:

- **Self-managed RevealX**: `EH_URL=https://<console address>` and `EH_API_KEY=` (Administration > Access Settings >
  API Access; create the key under a read-only user).
- **RevealX 360**: `EH_URL=https://<tenant>.api.cloud.extrahop.com`, `EH_CLIENT_ID=` and `EH_CLIENT_SECRET=` (REST API
  credential with a read-only privilege). Tokens are fetched and renewed automatically (they last ~10 minutes).

**Read-only by design**: the server sends only GETs and the search POSTs (`/detections/search`, `/devices/search`,
`/records/search`). Anything else (closing a detection, tagging, watchlists) is blocked in `extrahop.js` even if the
credential could do it. Credentials and tokens stay on the server; the browser only sees whether ExtraHop is set up.

### Self-signed certificate

An appliance still on ExtraHop's default certificate (`CN=unconfigured-device.example.net`) fails TLS checks. Don't
switch them off; pin the certificate:

```
node tools/pin-cert.js          # shows the certificate and its SHA-256 fingerprint
node tools/pin-cert.js --save   # after comparing the fingerprint with the console
```

That saves `certs/extrahop.pem` and `EH_TLS_FINGERPRINT` in `.env` (both git-ignored). Alkern NDR then accepts exactly
that certificate and refuses any other before the API key is sent. When the appliance gets a new certificate, run the
tool again.

## SentinelOne (Sync only)

Sync reads the agent list (`GET /web/api/v2.1/agents`, nothing else; `s1.js` refuses any other path) of the console
in `S1_URL`, with the token in `S1_TOKEN` (`.env`; a Viewer token is enough). Only https://<name>.sentinelone.net consoles. The token stays on the server. Agents are
cached 15 minutes, RevealX devices 30 minutes (`/api/sync?days=1|7|30`, **Refresh** = `&fresh=1`).

## Threat intel

Same keys and rules as Alkern-EDR (`VT_API_KEY`, `OTX_API_KEY`, `ABUSECH_AUTH_KEY`, `ABUSEIPDB_API_KEY`,
`HYBRID_ANALYSIS_API_KEY`). Only public IPs, domains and hashes are sent; private ranges and `.local` / `.corp` /
`INTERNAL_DOMAINS` are refused by the server. Results are cached in `cache/intel-cache.json` (hashes 24 h, IPs /
domains 6 h); the VirusTotal free-tier queue (4/min, 500/day) is respected.

## How the numbers are built

- Detections come from `POST /api/v1/detections/search` for the chosen period, 200 per page, newest 4,000 at most
  (the UI says when that cap is hit), cached 5 minutes per period (**Refresh** reloads).
- **Security** = any `sec` / `sec.*` category; everything else (`perf.*`) is an operations detection.
- **Open** = not `closed` (RevealX firmware without a status field counts every detection as open).
- **Risk**: 80+ high, 31–79 medium, 1–30 low (as in the console).
- Participant devices are resolved with `GET /devices/{id}` (cached 30 minutes), detection type names with
  `GET /detections/formats` (cached a day).

## Privacy

`.env`, `certs/`, `cache/` and `reports/` are git-ignored. Real detections, device names and IPs are never written to
the repo; history and settings live in the browser only.

## Front end

React 19 + TypeScript + Tailwind v3 in `web/` (colors only from the `:root` tokens, checked by
`test/style.test.js`). Built with esbuild-wasm into `public/next/`, which is
committed, so `start.bat` needs no build. After a change in `web/src`: `cd web`, `npm run typecheck`, `npm run build`,
then commit with `git add -A public/next`. Install only with `npm install --ignore-scripts` inside `web/` (no native
binaries: no Vite, esbuild.exe or Tailwind v4). Times are shown in WIB (Asia/Jakarta). Hash routes (`#/home`,
`#/detections?risk=80`, `#/detections/id/<id>`, `#/devices/<id>`, `#/lookup/<ioc>`, `#/reports/<id>`, …); lookup history
and settings stay in this browser under the same `ndr.*` keys. Dark theme only. Printed reports use their own white A4 stylesheet with named colors (`web/src/lib/report.ts`).

## Development

`npm test` runs the unit and route tests (no network). Files:

| File | What |
| --- | --- |
| `server.js` | HTTP server, routes, static files |
| `extrahop.js` | RevealX client (auth, TLS pinning, read-only guard) and the dashboard / detections / devices views |
| `s1.js` / `correlate.js` | SentinelOne agent list (read-only) and the device ↔ agent match for Sync |
| `intel.js` | Threat intel sources, verdict, cache (shared logic with Alkern-EDR) |
| `demo.js` | Demo data for `DEMO=1` (RevealX, SentinelOne and intel answers, no network) |
| `web/src/` | React front end: pages (dashboard, detections, devices, sync, lookup, history, reports, settings), drawers, global search, report print |
| `public/next/` | Built front end (committed), served at `/` |
| `tools/pin-cert.js` | Pins a self-signed appliance certificate |

## License

MIT, see `LICENSE`. Not affiliated with ExtraHop or SentinelOne; RevealX and SentinelOne are trademarks of their owners.

## Support
This tool is free and open source. If it saves you some time, you can support the work here:

[![Support me on Ko-fi](https://img.shields.io/badge/Ko--fi-Support%20Alkern-F2A33A?logo=ko-fi&logoColor=white)](https://ko-fi.com/alkern)

Contact: [LinkedIn](https://www.linkedin.com/in/kevinalkern) · [Ko-fi](https://ko-fi.com/alkern)
