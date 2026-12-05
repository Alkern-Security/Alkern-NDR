'use strict';
// Pins the RevealX appliance certificate (for consoles on ExtraHop's self-signed default certificate).
//   node tools/pin-cert.js          shows the certificate EH_URL presents
//   node tools/pin-cert.js --save   saves it to certs/extrahop.pem and sets EH_TLS_FINGERPRINT in .env
// Compare the fingerprint with the one the console shows (Administration > SSL Certificate) before saving.

const fs = require('fs');
const path = require('path');
const tls = require('tls');

const root = path.join(__dirname, '..');
const envFile = path.join(root, '.env');
const env = fs.existsSync(envFile) ? require('util').parseEnv(fs.readFileSync(envFile, 'utf8')) : {};
const raw = String(process.argv.find(a => /^https?:\/\/|^\d+\.\d+\.\d+\.\d+/.test(a)) || env.EH_URL || process.env.EH_URL || '').trim();
if (!raw) { console.error('Set EH_URL in .env first (e.g. https://192.0.2.10).'); process.exit(1); }
const url = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);

const sock = tls.connect({ host: url.hostname, port: Number(url.port) || 443, rejectUnauthorized: false, servername: /^[\d.]+$/.test(url.hostname) ? undefined : url.hostname }, () => {
  const c = sock.getPeerCertificate(true);
  sock.end();
  const pem = `-----BEGIN CERTIFICATE-----\n${c.raw.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
  console.log(`Host:        ${url.host}`);
  console.log(`Subject:     ${c.subject?.CN || JSON.stringify(c.subject)}`);
  console.log(`Issuer:      ${c.issuer?.CN || JSON.stringify(c.issuer)}`);
  console.log(`Valid:       ${c.valid_from} -> ${c.valid_to}`);
  console.log(`SHA-256:     ${c.fingerprint256}`);
  console.log(`Trusted now: ${sock.authorized ? 'yes (publicly trusted, no pin needed)' : `no (${sock.authorizationError})`}`);
  if (!process.argv.includes('--save')) {
    console.log('\nCheck the fingerprint, then run again with --save to pin it.');
    return;
  }
  fs.mkdirSync(path.join(root, 'certs'), { recursive: true });
  fs.writeFileSync(path.join(root, 'certs', 'extrahop.pem'), pem);
  let text = fs.existsSync(envFile) ? fs.readFileSync(envFile, 'utf8') : '';
  const line = `EH_TLS_FINGERPRINT=${c.fingerprint256}`;
  text = /^EH_TLS_FINGERPRINT=.*$/m.test(text) ? text.replace(/^EH_TLS_FINGERPRINT=.*$/m, line) : `${text.replace(/\s*$/, '')}\n${line}\n`;
  fs.writeFileSync(envFile, text);
  console.log('\nSaved certs/extrahop.pem and EH_TLS_FINGERPRINT in .env. Restart start.bat.');
});
sock.on('error', e => { console.error(`Could not connect to ${url.host}: ${e.message}`); process.exit(1); });
