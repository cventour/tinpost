import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeLab, eml } from './helpers.js';
import { Delivery } from '../src/delivery.js';
import { createSmtpServer } from '../src/smtp.js';
import { createWebServer } from '../src/web/server.js';
import { LogBuffer, recordingLogger } from '../src/logbuf.js';
import { relayConfig, relayMessage, testRelay } from '../src/relay.js';
import { makeCerts, startTlsGateway } from './tls-fixtures.js';

/**
 * The sweep: run the TLS flows with a distinctive relay password and a generated key,
 * collect everything that could carry them (every log line, every page, every result
 * and error string) and check none of it does.
 */

const PASSWORD = 'Zq7-canary-relay-pass-Wm4!';
const certs = makeCerts();

/** Every 40-character run of the key's base64 body, so a partial leak is caught too. */
function keyRuns(pem) {
  const body = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const runs = [];
  for (let i = 0; i + 40 <= body.length; i += 40) runs.push(body.slice(i, i + 40));
  // Offsets inside a line, in case a leak is not aligned to the start.
  for (let i = 7; i + 40 <= body.length; i += 40) runs.push(body.slice(i, i + 40));
  return runs;
}

const SECRET_KEYS = Object.values(certs).filter((p) => p?.key);
const FORBIDDEN = [PASSWORD, 'PRIVATE KEY', ...SECRET_KEYS.flatMap((p) => keyRuns(p.key))];

test('the sweep itself can see a leak', () => {
  assert.ok(FORBIDDEN.length > 50);
  assert.ok(FORBIDDEN.every((s) => s.length >= 11));
  assert.ok(keyRuns(certs.leaf.key).every((r) => certs.leaf.key.replace(/\s+/g, '').includes(r)));
});

const mail = (subject) =>
  eml(['From: a@lab.local', 'To: b@example.test', `Subject: ${subject}`, `Message-ID: <${subject}@lab.local>`, '', 'body', '']);

/** A raw SMTP client, enough to read a reply and upgrade to TLS. */
async function client(port, host) {
  let socket = net.connect(port, host);
  let buf = '';
  const watchers = [];
  const attach = (s) => {
    s.on('data', (d) => {
      buf += d;
      watchers.forEach((w) => w());
    });
    s.on('error', () => {});
  };
  attach(socket);
  const reply = () =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timed out: ${JSON.stringify(buf)}`)), 5000);
      const check = () => {
        const m = buf.match(/^(?:\d{3}-.*\r\n)*\d{3} .*\r\n/);
        if (!m) return;
        clearTimeout(timer);
        watchers.splice(watchers.indexOf(check), 1);
        buf = buf.slice(m[0].length);
        resolve(m[0]);
      };
      watchers.push(check);
      check();
    });
  const greeting = await reply();
  return {
    greeting,
    async cmd(line) {
      socket.write(`${line}\r\n`);
      return reply();
    },
    async upgrade() {
      const raw = socket;
      raw.removeAllListeners('data');
      socket = tls.connect({ socket: raw, ca: certs.ca.cert, servername: 'localhost' });
      attach(socket);
      await new Promise((res, rej) => {
        socket.once('secure', res);
        socket.once('error', rej);
      });
    },
    close: () => socket.destroy(),
  };
}

test('no password, private key or key fragment appears in any log, page, result or error', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'tinpost-secrets-'));
  const lab = await makeLab({ host: '::' });
  const seen = []; // everything that could carry a secret, with where it came from
  const record = (where, value) => seen.push({ where, text: typeof value === 'string' ? value : JSON.stringify(value) });

  const lines = [];
  const base = { info: (m) => lines.push(m), warn: (m) => lines.push(m), error: (m) => lines.push(m) };
  const logs = new LogBuffer();
  const logger = recordingLogger(base, logs);
  const delivery = new Delivery({ db: lab.db, blobs: lab.blobs, maxSize: lab.config.maxSize, scanner: lab.scanner, logger, timeline: lab.timeline });
  const web = await createWebServer({ ...lab, config: lab.config, delivery, logger, logs });
  const smtp = createSmtpServer({ ...lab, delivery, logger });
  await smtp.listen();

  const gateways = [];
  const gateway = async (opts) => {
    const gw = await startTlsGateway({ auth: { user: 'u', pass: PASSWORD }, ...opts });
    gateways.push(gw);
    return gw;
  };
  t.after(async () => {
    await web.close();
    await smtp.close();
    for (const gw of gateways) await gw.close();
    await lab.cleanup();
    rmSync(dir, { recursive: true, force: true });
  });

  const certFile = join(dir, 'gw.crt');
  const keyFile = join(dir, 'gw.key');
  writeFileSync(certFile, certs.leaf.cert);
  writeFileSync(keyFile, certs.leaf.key);

  const post = async (url, form) => {
    const res = await web.app.inject({
      method: 'POST',
      url,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams(form).toString(),
    });
    record(`POST ${url}`, res.body);
    return res;
  };
  const get = async (url) => {
    const res = await web.app.inject({ method: 'GET', url });
    assert.equal(res.statusCode, 200, url);
    record(`GET ${url}`, res.body);
    return res;
  };
  const form = (port, extra = {}) => ({
    relay_enabled: '1',
    relay_host: '127.0.0.1',
    relay_port: String(port),
    relay_timeout: '5',
    relay_auth: '1',
    relay_user: 'u',
    relay_pass: PASSWORD,
    relay_local_domains: 'lab.local',
    relay_return_hosts: '127.0.0.1',
    relay_tls: 'off',
    relay_tls_verify: 'off',
    smtp_starttls: '0',
    ...extra,
  });
  const configure = (port, settings) => {
    const f = form(port, settings);
    for (const [k, v] of Object.entries(f)) lab.db.setSetting(k, String(v));
  };
  /** One send through delivery (logs, record) and one straight through the relay client (result strings). */
  const send = async (name, extra = {}) => {
    const r = await delivery.deliverRaw(mail(name), { envelopeFrom: 'a@lab.local', envelopeRecipients: ['b@example.test'] });
    record(`delivery ${name}`, r);
    const direct = await relayMessage({ ...relayConfig(lab.db), ...extra }, { from: 'a@lab.local', to: ['b@example.test'], raw: mail(`${name}-direct`) });
    record(`relayMessage ${name}`, direct);
    return direct;
  };

  // Sends in each mode.
  const tlsGw = await gateway({ ...certs.selfSigned, starttls: true });
  const plainGw = await gateway({ ...certs.selfSigned, starttls: false });

  configure(plainGw.port, {});
  await send('off-plain');
  configure(tlsGw.port, {});
  await send('off-tls-gateway');

  configure(tlsGw.port, { relay_tls: 'opportunistic' });
  assert.equal((await send('if-offered-tls')).ok, true);
  configure(plainGw.port, { relay_tls: 'opportunistic' });
  assert.equal((await send('if-offered-plain')).ok, true); // goes plain by the operator's choice; the sweep is about what is logged, not the wire
  configure(tlsGw.port, { relay_tls: 'required' });
  assert.equal((await send('required-tls')).ok, true);
  configure(plainGw.port, { relay_tls: 'required' });
  assert.equal((await send('required-plain')).ok, false);

  // The password did reach the gateway inside TLS, so the sweep is not passing on an empty run.
  assert.ok(tlsGw.passwords.includes(PASSWORD));

  // Pin: pinned through Test connection, a send passes, then a different certificate is refused.
  const pinSettings = { relay_tls: 'required', relay_tls_verify: 'pin' };
  configure(tlsGw.port, pinSettings);
  record('testRelay before pin', await testRelay(lab.db));
  const pinned = await post('/admin/relay/test', form(tlsGw.port, pinSettings));
  assert.match(pinned.body, /pinned/);
  assert.equal((await send('pinned')).ok, true);
  tlsGw.swapCert(certs.selfSigned2);
  const swapped = tlsGw;
  const mismatch = await send('pin-mismatch');
  assert.equal(mismatch.ok, false);
  assert.match(mismatch.error, /certificate has changed/);
  const repin = await post('/admin/relay/test', form(tlsGw.port, pinSettings));
  assert.match(repin.body, /pin updated/);
  const before = swapped.passwords.length;
  await post('/admin/relay/test', form(tlsGw.port, pinSettings)); // now unchanged, so the login goes
  assert.equal(swapped.passwords.length, before + 1);

  // Full check: fails on a self-signed certificate, with and without a trusted CA.
  const fullSettings = { relay_tls: 'required', relay_tls_verify: 'full' };
  configure(swapped.port, fullSettings);
  const full = await send('full-fails');
  assert.equal(full.ok, false);
  assert.match(full.error, /failed the full check/);
  const fullPage = await post('/admin/relay/test', form(swapped.port, fullSettings));
  assert.match(fullPage.body, /not verified/);
  const good = await gateway({ ...certs.leaf, starttls: true });
  configure(good.port, fullSettings);
  record('full ok', await testRelay(lab.db, { ca: certs.ca.cert }));
  assert.equal((await send('full-ok', { ca: certs.ca.cert })).ok, true);

  // Admin page GET and POST, with the inbound STARTTLS section filled in.
  await get('/admin/relay');
  await post('/admin/relay', form(good.port, { relay_tls: 'opportunistic', smtp_starttls: '1', smtp_tls_cert: certFile, smtp_tls_key: keyFile }));
  await get('/admin/relay');
  await post('/admin/relay', form(good.port, { relay_tls: 'off', smtp_starttls: '0' })); // login on, STARTTLS off: the warning path
  await get('/admin/relay');
  // A bad key path must not echo file contents.
  writeFileSync(join(dir, 'bad.key'), certs.selfSigned2.key);
  await post('/admin/relay', form(good.port, { smtp_starttls: '1', smtp_tls_cert: certFile, smtp_tls_key: join(dir, 'bad.key') }));
  await get('/admin/relay');

  // Inbound STARTTLS: the gateway upgrades; the Timeline and Logs record it.
  for (const [k, v] of Object.entries(form(good.port, { relay_tls: 'off', smtp_starttls: '1', smtp_tls_cert: certFile, smtp_tls_key: keyFile }))) {
    lab.db.setSetting(k, String(v));
  }
  const c = await client(smtp.address().port, '127.0.0.1');
  record('inbound greeting', c.greeting);
  const ehlo = await c.cmd('EHLO gw.test');
  record('inbound ehlo', ehlo);
  assert.match(ehlo, /STARTTLS/);
  record('inbound starttls', await c.cmd('STARTTLS'));
  await c.upgrade();
  record('inbound ehlo 2', await c.cmd('EHLO gw.test'));
  await c.cmd('MAIL FROM:<a@example.test>');
  await c.cmd('RCPT TO:<b@lab.local>');
  await c.cmd('DATA');
  const accepted = await c.cmd('From: a@example.test\r\nTo: b@lab.local\r\nSubject: back\r\n\r\nbody\r\n.');
  record('inbound data', accepted);
  assert.match(accepted, /^250/);
  c.close();

  // Logs and Timeline pages, and the log download.
  await get('/admin/logs');
  await get('/admin/logs?channel=relay');
  await get('/admin/logs.txt');
  await get('/api/admin/logs');
  await get('/timeline');

  record('log lines', lines.join('\n'));
  record('log buffer', logs.select({}).map((l) => l.text).join('\n'));

  assert.ok(lines.some((l) => l.startsWith('relay:')), 'the run should have produced relay log lines');
  assert.ok(seen.length > 30);
  for (const { where, text } of seen) {
    for (const needle of FORBIDDEN) {
      assert.ok(!text.includes(needle), `${where} leaked a secret (${needle.length > 12 ? `${needle.slice(0, 6)}...` : needle})`);
    }
  }
});
