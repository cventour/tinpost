import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeLab } from './helpers.js';
import { createWebServer } from '../src/web/server.js';
import { makeCerts, startTlsGateway, peerCertificateOf } from './tls-fixtures.js';
import { describePeerCertificate } from '../src/tlsinfo.js';

/** Admin > Upstream relay: the Encryption section, warnings, save checks, the Test connection card. */

const certs = makeCerts();
const FORM = {
  relay_enabled: '1',
  relay_host: '127.0.0.1',
  relay_port: '25',
  relay_timeout: '5',
  relay_auth: '0',
  relay_user: '',
  relay_local_domains: 'lab.local',
  relay_return_hosts: '',
};

async function setup(t, { gateway = null } = {}) {
  const lab = await makeLab();
  const lines = [];
  const logger = { info: (l) => lines.push(l), error: (l) => lines.push(l) };
  const web = await createWebServer({ ...lab, config: lab.config, logger, logs: null });
  const gw = gateway ? await startTlsGateway(gateway) : null;
  t.after(async () => {
    await web.close();
    await gw?.close();
    await lab.cleanup();
  });
  const post = (url, form) =>
    web.app.inject({
      method: 'POST',
      url,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams(form).toString(),
    });
  const get = () => web.app.inject({ method: 'GET', url: '/admin/relay' });
  return { lab, lines, post, get, gw, app: web.app };
}

const text = (html) => html.replace(/<[^>]+>/g, ' ').replace(/&mdash;/g, '—').replace(/&#34;/g, '"').replace(/\s+/g, ' ');
const fp = async (pair) => describePeerCertificate(await peerCertificateOf(pair)).fingerprint;
const WARNING = 'The gateway password crosses the network in the clear. Turn on STARTTLS to the gateway.';
const LOGLINE = 'relay: warning: login is on and STARTTLS is off; the gateway password crosses the network in the clear';

// ---------- the page ----------

test('GET shows the Encryption section between Upstream server and Authentication, with defaults', async (t) => {
  const { get } = await setup(t);
  const body = (await get()).body;
  const at = (s) => body.indexOf(s);
  assert.ok(at('<h2>Upstream server</h2>') < at('<h2>Encryption</h2>'));
  assert.ok(at('<h2>Encryption</h2>') < at('<h2>Authentication</h2>'));
  assert.ok(at('<h2>Authentication</h2>') < at('<h2>Routing</h2>'));
  assert.match(body, /<select id="f-relay_tls" name="relay_tls">[\s\S]*?<option value="off" selected>Off<\/option>[\s\S]*?If offered[\s\S]*?Required/);
  assert.match(body, /<select id="f-relay_tls_verify" name="relay_tls_verify">[\s\S]*?<option value="off" selected>Off/);
  assert.match(body, /<select id="f-smtp_starttls" name="smtp_starttls">[\s\S]*?<option value="0" selected>Off/);
  assert.match(body, /name="smtp_tls_cert"/);
  assert.match(body, /name="smtp_tls_key"/);
  assert.doesNotMatch(text(body), /Only used when STARTTLS is on\./);
  assert.equal(text(body).match(/Only used when STARTTLS to the gateway is not Off/g).length, 1);
  assert.doesNotMatch(body, /class="warn"/);
  assert.doesNotMatch(body, /\bNEW\b/);
});

test('every existing element of the page is still there by default', async (t) => {
  const { get } = await setup(t);
  const body = (await get()).body;
  for (const name of ['relay_enabled', 'relay_host', 'relay_port', 'relay_timeout', 'relay_auth', 'relay_user', 'relay_pass', 'relay_local_domains', 'relay_return_hosts']) {
    assert.match(body, new RegExp(`name="${name}"`));
  }
  assert.match(body, /How mail is routed/);
  assert.match(body, /formaction="\/admin\/relay\/test">Test connection/);
  assert.doesNotMatch(body, /Connected to/);
});

test('the intro does not claim the link is always plain', async (t) => {
  const { get } = await setup(t);
  const lede = (await get()).body.match(/<p class="lede">([\s\S]*?)<\/p>/)[1];
  assert.doesNotMatch(lede, /\b(plain|no TLS)\b/i);
});

// ---------- saving ----------

test('each choice saves and is shown selected', async (t) => {
  const { lab, post } = await setup(t);
  const saved = await post('/admin/relay', { ...FORM, relay_tls: 'required', relay_tls_verify: 'pin', smtp_starttls: '0' });
  assert.equal(saved.statusCode, 200);
  assert.equal(lab.db.getSetting('relay_tls'), 'required');
  assert.equal(lab.db.getSetting('relay_tls_verify'), 'pin');
  assert.match(saved.body, /<option value="required" selected>Required/);
  assert.match(saved.body, /<option value="pin" selected>Pin fingerprint/);
  const again = await post('/admin/relay', { ...FORM, relay_tls: 'opportunistic', relay_tls_verify: 'full' });
  assert.match(again.body, /<option value="opportunistic" selected>If offered/);
  assert.match(again.body, /<option value="full" selected>Full check/);
});

test('an invalid choice is rejected and nothing is saved', async (t) => {
  const { lab, post } = await setup(t);
  const res = await post('/admin/relay', { ...FORM, relay_host: 'changed.example', relay_tls: 'always' });
  assert.equal(res.statusCode, 400);
  assert.equal(lab.db.getSetting('relay_host') ?? '127.0.0.1', '127.0.0.1');
  assert.equal(lab.db.getSetting('relay_tls') ?? 'off', 'off');
});

test('the pin cannot be written from a form post', async (t) => {
  const { lab, post } = await setup(t);
  lab.db.setSetting('relay_tls_pin', '{"fingerprint":"AA"}');
  await post('/admin/relay', { ...FORM, relay_tls_pin: '{"fingerprint":"BB"}' });
  assert.equal(lab.db.getSetting('relay_tls_pin'), '{"fingerprint":"AA"}');
});

test('accepting STARTTLS needs a usable certificate and key, and a failure saves nothing', async (t) => {
  const { lab, post } = await setup(t);
  const bad = await post('/admin/relay', { ...FORM, relay_host: 'changed.example', smtp_starttls: '1', smtp_tls_cert: '/nonexistent/c.pem', smtp_tls_key: '/nonexistent/k.pem' });
  assert.equal(bad.statusCode, 400);
  assert.match(text(bad.body), /The certificate and key could not be used: cannot read \/nonexistent\/c\.pem: ENOENT\./);
  assert.equal(lab.db.getSetting('relay_host') ?? '127.0.0.1', '127.0.0.1');
  assert.equal(lab.db.getSetting('smtp_starttls') ?? '0', '0');
  assert.equal(lab.db.getSetting('smtp_tls_cert') ?? '', '');
  // what they typed comes back
  assert.match(bad.body, /value="\/nonexistent\/c\.pem"/);

  const none = await post('/admin/relay', { ...FORM, smtp_starttls: '1' });
  assert.equal(none.statusCode, 400);
  assert.match(text(none.body), /could not be used: no certificate and key files are set\./);
});

test('a good certificate and key saves, and the page shows subject and expiry only', async (t) => {
  const { lab, post, get } = await setup(t);
  const dir = lab.config.dataDir;
  writeFileSync(join(dir, 'gw.crt'), certs.leaf.cert);
  writeFileSync(join(dir, 'gw.key'), certs.leaf.key);
  const form = { ...FORM, smtp_starttls: '1', smtp_tls_cert: join(dir, 'gw.crt'), smtp_tls_key: join(dir, 'gw.key') };
  const ok = await post('/admin/relay', form);
  assert.equal(ok.statusCode, 200);
  assert.equal(lab.db.getSetting('smtp_starttls'), '1');
  assert.match(ok.body, /<option value="1" selected>On<\/option>/);
  const page = (await get()).body;
  assert.match(text(page), /Certificate: localhost, expires \d{4}-\d{2}-\d{2}/);
  assert.doesNotMatch(page, /PRIVATE KEY|BEGIN CERTIFICATE/);
});

test('with STARTTLS acceptance off the paths are only checked by type', async (t) => {
  const { lab, post } = await setup(t);
  const ok = await post('/admin/relay', { ...FORM, smtp_starttls: '0', smtp_tls_cert: '/nowhere/c.pem', smtp_tls_key: '/nowhere/k.pem' });
  assert.equal(ok.statusCode, 200);
  assert.equal(lab.db.getSetting('smtp_tls_cert'), '/nowhere/c.pem');
  const rel = await post('/admin/relay', { ...FORM, smtp_tls_cert: 'relative/c.pem' });
  assert.equal(rel.statusCode, 400);
});

// ---------- the login-in-the-clear warning ----------

const AUTH = { relay_auth: '1', relay_user: 'u', relay_pass: 'pw' };

test('warning shows on GET and after save when relay and login are on and STARTTLS is off, and logs once per save', async (t) => {
  const { post, get, lines } = await setup(t);
  const saved = await post('/admin/relay', { ...FORM, ...AUTH });
  assert.match(text(saved.body), new RegExp(WARNING.replace(/\./g, '\\.')));
  assert.match(saved.body, /class="warn"/);
  assert.equal(lines.filter((l) => l === LOGLINE).length, 1);
  assert.match(text((await get()).body), /crosses the network in the clear/);
  assert.equal(lines.filter((l) => l === LOGLINE).length, 1, 'a GET logs nothing');
  assert.ok(lines.some((l) => l.startsWith('admin: upstream relay settings updated (')));
  await post('/admin/relay', { ...FORM, ...AUTH });
  assert.equal(lines.filter((l) => l === LOGLINE).length, 2);
});

test('no warning and no log when login is off, the relay is off, or STARTTLS is on', async (t) => {
  const { post, lines } = await setup(t);
  for (const form of [
    { ...FORM },
    { ...FORM, ...AUTH, relay_enabled: '0' },
    { ...FORM, ...AUTH, relay_tls: 'opportunistic' },
    { ...FORM, ...AUTH, relay_tls: 'required' },
  ]) {
    const res = await post('/admin/relay', form);
    assert.doesNotMatch(res.body, /crosses the network/);
  }
  assert.equal(lines.filter((l) => l.includes('crosses the network')).length, 0);
});

test('the Off warning sits below the STARTTLS setting it refers to', async (t) => {
  const { post } = await setup(t);
  const body = (await post('/admin/relay', { ...FORM, ...AUTH })).body;
  assert.ok(body.indexOf('id="f-relay_tls"') < body.indexOf(WARNING.slice(0, 40)));
});

test('the Off warning also shows on the page that rejects a bad save', async (t) => {
  const { post } = await setup(t);
  const bad = await post('/admin/relay', { ...FORM, ...AUTH, relay_tls: 'off', relay_timeout: 'abc' });
  assert.equal(bad.statusCode, 400);
  assert.match(text(bad.body), new RegExp(WARNING.replace(/\./g, '\\.')));
  const none = await post('/admin/relay', { ...FORM, relay_tls: 'off', relay_timeout: 'abc' });
  assert.equal(none.statusCode, 400);
  assert.doesNotMatch(none.body, /crosses the network/);
});

const IFOFFERED = 'With If offered and login on, the password is sent unencrypted when the gateway does not offer STARTTLS. Choose Required to never send in the clear.';

test('If offered with login on warns that the password goes unencrypted when STARTTLS is not offered, and only then', async (t) => {
  const { post, get } = await setup(t);
  const saved = await post('/admin/relay', { ...FORM, ...AUTH, relay_tls: 'opportunistic' });
  assert.match(saved.body, /class="warn"/);
  assert.ok(text(saved.body).includes(IFOFFERED));
  assert.ok(text((await get()).body).includes(IFOFFERED));
  const bad = await post('/admin/relay', { ...FORM, ...AUTH, relay_tls: 'opportunistic', relay_timeout: 'abc' });
  assert.equal(bad.statusCode, 400);
  assert.ok(text(bad.body).includes(IFOFFERED));
  for (const form of [
    { ...FORM, relay_tls: 'opportunistic' },
    { ...FORM, ...AUTH, relay_tls: 'opportunistic', relay_enabled: '0' },
    { ...FORM, ...AUTH, relay_tls: 'required' },
    { ...FORM, ...AUTH, relay_tls: 'off' },
  ]) {
    const res = await post('/admin/relay', form);
    assert.ok(!text(res.body).includes(IFOFFERED), JSON.stringify(form));
  }
});

test('certificate and key rows are muted while accepting STARTTLS is Off, and not when it is On', async (t) => {
  const { get, post } = await setup(t);
  const row = (body, key) => body.match(new RegExp(`<div class="setting wide( muted)?">\\s*<div>\\s*<label class="setting-label" for="f-${key}"`));
  const off = (await get()).body;
  assert.ok(row(off, 'smtp_tls_cert')[1] && row(off, 'smtp_tls_key')[1]);
  const dir = mkdtempSync(join(tmpdir(), 'tinpost-web-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'c.pem'), certs.leaf.cert);
  writeFileSync(join(dir, 'k.pem'), certs.leaf.key);
  const on = await post('/admin/relay', { ...FORM, smtp_starttls: '1', smtp_tls_cert: join(dir, 'c.pem'), smtp_tls_key: join(dir, 'k.pem') });
  assert.equal(on.statusCode, 200);
  assert.ok(!row(on.body, 'smtp_tls_cert')[1] && !row(on.body, 'smtp_tls_key')[1]);
});

test('SMTP page: Running now says "no TLS" by default and adds the gateway-only STARTTLS only when it is on and loads', async (t) => {
  const { post, app, lab } = await setup(t);
  const running = async () => (await app.inject({ method: 'GET', url: '/admin' })).body.match(/<th>SMTP<\/th><td>(.*?)<\/td>/s)?.[1] ?? 'NO MATCH';
  assert.match(await running(), /, no TLS$/);
  const dir = mkdtempSync(join(tmpdir(), 'tinpost-smtp-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'c.pem'), certs.leaf.cert);
  writeFileSync(join(dir, 'k.pem'), certs.leaf.key);
  await post('/admin/relay', { ...FORM, smtp_starttls: '1', smtp_tls_cert: join(dir, 'c.pem'), smtp_tls_key: join(dir, 'k.pem') });
  assert.match(await running(), /, no TLS, STARTTLS for the gateway only$/);
  // On, but the certificate no longer loads: the page does not claim it.
  rmSync(join(dir, 'c.pem'));
  assert.match(await running(), /, no TLS$/);
  // Off again.
  lab.db.setSetting('smtp_starttls', '0');
  assert.match(await running(), /, no TLS$/);
});

// ---------- Test connection ----------

const testPage = async (ctx, form) => text((await ctx.post('/admin/relay/test', form)).body);

test('Off mode: the old notice, plus the STARTTLS line and login row', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.selfSigned, starttls: true } });
  const page = await testPage(ctx, { ...FORM, relay_port: String(ctx.gw.port) });
  assert.match(page, new RegExp(`Saved\\. 127\\.0\\.0\\.1:${ctx.gw.port} answered\\. No mail was sent\\.`));
  assert.match(page, /STARTTLS not used because STARTTLS is Off/);
  assert.match(page, /Login not used/);
  assert.doesNotMatch(page, /Protocol|SHA-256/);
  const authed = await setup(t, { gateway: { ...certs.selfSigned, auth: { user: 'u', pass: 'pw' } } });
  const p2 = await testPage(authed, { ...FORM, ...AUTH, relay_port: String(authed.gw.port) });
  assert.match(p2, /Login sent in the clear/);
  assert.ok(authed.lines.some((l) => l.startsWith('admin: relay test succeeded for 127.0.0.1:')));
});

test('If offered: the card shows protocol, certificate, fingerprint and login inside TLS', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.selfSigned, starttls: true, auth: { user: 'u', pass: 'pw' } } });
  const page = await testPage(ctx, { ...FORM, ...AUTH, relay_port: String(ctx.gw.port), relay_tls: 'opportunistic' });
  const f = await fp(certs.selfSigned);
  assert.match(page, new RegExp(`Connected to 127\\.0\\.0\\.1:${ctx.gw.port} — STARTTLS offered and used`));
  assert.match(page, /Protocol TLS 1\.[23] · \S+/);
  assert.doesNotMatch(page, /TLSv1/);
  assert.match(page, /Certificate localhost, self-signed, expires \d{4}-\d{2}-\d{2}/);
  assert.ok(page.includes(`SHA-256 ${f}`));
  assert.match(page, /Login sent inside TLS/);
  assert.ok(ctx.lines.some((l) => /^relay: test connection to 127\.0\.0\.1:\d+: TLSv1\.\d \(\S+\), certificate SHA-256 /.test(l) && l.endsWith(f)));
  assert.ok(ctx.lines.some((l) => l.startsWith('admin: relay test succeeded for 127.0.0.1:')));
});

test('If offered against a plain gateway: not offered, nothing encrypted, login in the clear', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.selfSigned, starttls: false, auth: { user: 'u', pass: 'pw' } } });
  const page = await testPage(ctx, { ...FORM, relay_port: String(ctx.gw.port), relay_tls: 'opportunistic' });
  assert.match(page, /Connected to 127\.0\.0\.1:\d+ — STARTTLS not offered/);
  assert.match(page, /Login not used/);
});

test('If offered against a plain gateway with login on: logs in over plain SMTP and the card says so', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.selfSigned, starttls: false, auth: { user: 'u', pass: 'pw' } } });
  const page = await testPage(ctx, { ...FORM, ...AUTH, relay_port: String(ctx.gw.port), relay_tls: 'opportunistic' });
  assert.match(page, /Connected to 127\.0\.0\.1:\d+ — STARTTLS not offered/);
  assert.match(page, /Login sent in the clear/);
  assert.deepEqual(ctx.gw.passwords, ['pw']);
});

test('Required against a plain gateway fails with the error and no certificate rows', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.selfSigned, starttls: false } });
  const page = await testPage(ctx, { ...FORM, relay_port: String(ctx.gw.port), relay_tls: 'required' });
  assert.match(page, /Saved, but the test failed\./);
  assert.match(page, /did not offer STARTTLS/);
  assert.doesNotMatch(page, /SHA-256/);
});

test('Pin mode: first test pins, second says pinned, a changed certificate says updated and skips login', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.selfSigned, starttls: true, auth: { user: 'u', pass: 'pw' } } });
  const form = { ...FORM, ...AUTH, relay_port: String(ctx.gw.port), relay_tls: 'required', relay_tls_verify: 'pin' };
  const f1 = await fp(certs.selfSigned);
  const first = await testPage(ctx, form);
  assert.ok(first.includes(`SHA-256 ${f1} (pinned)`), first);
  const second = await testPage(ctx, form);
  assert.ok(second.includes(`SHA-256 ${f1} (pinned)`));
  ctx.gw.swapCert(certs.selfSigned2);
  const f2 = await fp(certs.selfSigned2);
  const third = await testPage(ctx, form);
  assert.ok(third.includes(`SHA-256 ${f2} (pin updated: was ${f1} now ${f2})`), third);
  assert.match(third, /Login not sent: the certificate changed \(press Test connection again\)/);
});

test('Full check failing on a self-signed certificate shows the error and the fingerprint, marked not verified', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.selfSigned, starttls: true } });
  const page = await testPage(ctx, { ...FORM, relay_port: String(ctx.gw.port), relay_tls: 'required', relay_tls_verify: 'full' });
  const f = await fp(certs.selfSigned);
  assert.match(page, /Saved, but the test failed\. .*full check/);
  assert.ok(page.includes(`SHA-256 ${f} (not verified)`), page);
  assert.match(page, /Certificate localhost, self-signed, expires \d{4}-\d{2}-\d{2} \(not verified\)/);
});

test('a hostile certificate subject is escaped and control characters are stripped', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.hostile, starttls: true } });
  const res = await ctx.post('/admin/relay/test', { ...FORM, relay_port: String(ctx.gw.port), relay_tls: 'required' });
  assert.doesNotMatch(res.body, /<script>alert/);
  assert.match(res.body, /&lt;script&gt;alert\(1\)/);
  assert.doesNotMatch(res.body, /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/);
  assert.ok(ctx.lines.every((l) => !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(l)));
});

test('Test connection works with the relay switched off, and a bare post tests what is saved', async (t) => {
  const ctx = await setup(t, { gateway: { ...certs.selfSigned, starttls: true } });
  const page = await testPage(ctx, { ...FORM, relay_enabled: '0', relay_port: String(ctx.gw.port), relay_tls: 'required' });
  assert.match(page, /Connected to 127\.0\.0\.1:\d+ — STARTTLS offered and used/);
  const bare = text((await ctx.post('/admin/relay/test', {})).body);
  assert.match(bare, /Connected to/);
});
