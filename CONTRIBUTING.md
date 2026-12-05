# Contributing to Alkern-NDR

Issues and pull requests are welcome. Please keep to these ground rules:

Network detection workbench on ExtraHop RevealX (port 3100). Full map of features, files and settings: **`README.md`**.

## Rules
1. **Read-only toward ExtraHop.** Only GETs and the search POSTs (`/detections/search`, `/devices/search`, `/records/search`). Never add a call that closes, tags, assigns or changes anything; the guard in `extrahop.js` stays.
2. **Read-only toward SentinelOne.** `s1.js` reads the agent list only; never widen its allowlist.
3. **TLS:** never switch certificate checks off. A self-signed appliance is pinned with `node tools/pin-cert.js` (compare the fingerprint, then `--save`).
4. **Never commit `.env`** (API keys / client secret). Credentials and tokens stay on the server.
5. **Real data stays local:** `.env`, `certs/`, `cache/`, `reports/` are git-ignored; no device names, internal IPs or detections in committed files.
6. **Threat intel:** only public IPs, domains and hashes leave the machine; keep the private-range / internal-domain refusal in `intel.js`.
7. **UI:** React in `web/` (see README › Front end), colors only from the `:root` tokens in `web/src/index.css` (test/style.test.js); English UI text. Build with `npm run build` in `web/` (esbuild-wasm, Tailwind v3 JS CLI; no Vite, esbuild.exe or Tailwind v4), install only with `npm install --ignore-scripts`, commit `public/next/`.
8. `npm test` must pass before a commit; update `README.md` when adding a feature, route or setting.
9. Priorities: Critical / High / Medium / Low.
