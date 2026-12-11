import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeLab, eml } from './helpers.js';
import { Delivery } from '../src/delivery.js';
import { importBuffer } from '../src/import.js';
import { Timeline } from '../src/timeline.js';
import { makeCerts, startTlsGateway } from './tls-fixtures.js';
import { parseTlsRecord } from '../src/tlsinfo.js';
import { testRelay } from '../src/relay.js';
import { inspectMessage } from '../src/inspect.js';

/**
 * What delivery does with the TLS facts: the per-message record, the Relay log lines
 * and the login warning. With TLS Off everything is the v0.9.0 text.
 */

const certs = makeCerts();

/** A lab whose delivery logs into an array, pointed at a stub gateway. */
async function setup(t, gatewayOptions = {}, settings = {}) {
  const gw = await startTlsGateway({ ...certs.selfSigned, starttls: true, ...gatewayOptions });
  const lab = await makeLab();
  t.after(async () => {
    await gw.close();
    await lab.cleanup();
  });
  const logs = [];
  const logger = { info: (m) => logs.push(m), warn: (m) => logs.push(m), error: (m) => logs.push(m) };
  const delivery = new Delivery({ db: lab.db, blobs: lab.blobs, maxSize: lab.config.maxSize, scanner: lab.scanner, logger, timeline: new Timeline(lab.db) });
  const all = {
    relay_enabled: '1',
    relay_host: '127.0.0.1',
    relay_port: String(gw.port),
    relay_local_domains: 'lab.local',
    relay_timeout: '5',
    smtp_name: 'tinpost.test',
    ...settings,
  };
  for (const [k, v] of Object.entries(all)) lab.db.setSetting(k, String(v));
  return { gw, lab, delivery, logs };
}

const mail = (from, to, subject) => eml([`From: ${from}`, `To: ${to}`, `Subject: ${subject}`, 'Message-ID: <' + subject + Math.random() + '@lab.local>', '', 'body', '']);
const send = (delivery) =>
  delivery.deliverRaw(mail('a@lab.local', 'b@example.test', 'hi'), {
    envelopeFrom: 'a@lab.local',
    envelopeRecipients: ['b@example.test'],
  });
const stored = (lab, id) => lab.db.getMessage(id);
const relayLines = (logs) => logs.filter((l) => l.startsWith('relay:'));
const SEND_LINE = (gw) => `relay: sent a message from a@lab.local to 127.0.0.1:${gw.port} for b@example.test (250 2.0.0 Queued)`;

test('Off mode: the relayed log line is the v0.9.0 text and nothing is recorded', async (t) => {
  const { gw, lab, delivery, logs } = await setup(t, { starttls: true });
  const r = await send(delivery);
  assert.equal(stored(lab, r.id).relay_tls, null);
  assert.deepEqual(relayLines(logs), [SEND_LINE(gw)]);
});

test('Off mode with login on: one warning per send, before the relayed line, and never the password', async (t) => {
  const { lab, delivery, logs } = await setup(t, { auth: { user: 'u', pass: 'secret-pw' } }, { relay_auth: '1', relay_user: 'u', relay_pass: 'secret-pw' });
  await send(delivery);
  await send(delivery);
  const lines = relayLines(logs);
  const w = (gw) => `relay: warning: logging in to 127.0.0.1:${gw} without TLS; the password crosses the network in the clear`;
  const port = lab.db.getSetting('relay_port');
  assert.equal(lines.filter((l) => l === w(port)).length, 2);
  assert.ok(lines[0] === w(port) && lines[1].startsWith('relay: sent a message'));
  assert.ok(!logs.join('\n').includes('secret-pw'));
});

test('no warning without login, with TLS on, or with the relay disabled', async (t) => {
  const a = await setup(t, {}, { relay_tls: 'opportunistic', relay_auth: '1', relay_user: 'u', relay_pass: 'p' });
  await send(a.delivery);
  assert.ok(!a.logs.some((l) => l.includes('warning')));

  const b = await setup(t, {});
  await send(b.delivery);
  assert.ok(!b.logs.some((l) => l.includes('warning')));

  const c = await setup(t, {}, { relay_enabled: '0', relay_auth: '1', relay_user: 'u', relay_pass: 'p' });
  await send(c.delivery);
  assert.deepEqual(c.logs, []);
});

test('If offered, TLS gateway: the message record and log line carry protocol and cipher', async (t) => {
  const { gw, lab, delivery, logs } = await setup(t, {}, { relay_tls: 'opportunistic' });
  const r = await send(delivery);
  const id = r.id;
  const rec = parseTlsRecord(stored(lab, id).relay_tls);
  assert.equal(rec.tls, true);
  assert.equal(rec.protocol, gw.protocol);
  assert.equal(rec.cipher, gw.cipher);
  assert.equal(relayLines(logs)[0], `relay: sent a message from a@lab.local to 127.0.0.1:${gw.port} for b@example.test over ${rec.protocol} (${rec.cipher}) (250 2.0.0 Queued)`);
});

test('If offered, plain gateway: recorded as no TLS, logged in the clear, plus the did-not-offer line', async (t) => {
  const { gw, lab, delivery, logs } = await setup(t, { starttls: false }, { relay_tls: 'opportunistic' });
  const r = await send(delivery);
  const id = r.id;
  assert.deepEqual(parseTlsRecord(stored(lab, id).relay_tls), { tls: false });
  assert.deepEqual(relayLines(logs), [
    `relay: gateway 127.0.0.1:${gw.port} did not offer STARTTLS; sent in the clear`,
    `relay: sent a message from a@lab.local to 127.0.0.1:${gw.port} for b@example.test in the clear (250 2.0.0 Queued)`,
  ]);
});

test('If offered with login on, plain gateway: sent, logged as unencrypted password, recorded as no TLS', async (t) => {
  const { gw, lab, delivery, logs } = await setup(
    t,
    { starttls: false, auth: { user: 'u', pass: 'secret-pw' } },
    { relay_tls: 'opportunistic', relay_auth: '1', relay_user: 'u', relay_pass: 'secret-pw' },
  );
  const r = await send(delivery);
  const m = stored(lab, r.id);
  assert.equal(m.relay_status, 'relayed');
  assert.equal(m.relay_tls, '{"tls":false}');
  assert.deepEqual(relayLines(logs), [
    `relay: gateway 127.0.0.1:${gw.port} did not offer STARTTLS; sent in the clear`,
    `relay: sent a message from a@lab.local to 127.0.0.1:${gw.port} for b@example.test in the clear (STARTTLS If offered; the gateway did not offer STARTTLS, so the password was sent unencrypted) (250 2.0.0 Queued)`,
  ]);
  assert.ok(!logs.join('\n').includes('secret-pw'));
});

test('failed after TLS: a gateway that refuses the recipients keeps the TLS record on the failed message', async (t) => {
  const { gw, lab, delivery } = await setup(t, { reject: true }, { relay_tls: 'opportunistic' });
  const r = await send(delivery);
  const m = stored(lab, r.id);
  assert.equal(m.relay_status, 'failed');
  const rec = parseTlsRecord(m.relay_tls);
  assert.equal(rec.tls, true);
  assert.equal(rec.protocol, gw.protocol);
  assert.equal(rec.cipher, gw.cipher);
});

test('Required, plain gateway: stored as failed with the exact error, nothing reached DATA', async (t) => {
  const { gw, lab, delivery, logs } = await setup(t, { starttls: false }, { relay_tls: 'required' });
  const r = await send(delivery);
  const id = r.id;
  const m = stored(lab, id);
  const err = 'The gateway did not offer STARTTLS and TLS is required, so nothing was sent.';
  assert.equal(m.relay_status, 'failed');
  assert.ok(m.relay_detail.includes(err));
  assert.equal(m.relay_tls, null);
  assert.ok(m.body_text.includes(err));
  assert.ok(logs.some((l) => l.startsWith('relay: could not relay') && l.includes(err)));
  assert.equal(gw.received.length, 0);
  assert.ok(!gw.commands.includes('DATA'));
});

/** The Inspect route for a stored message, built the way the inspect page builds it. */
const routeOf = (lab, id) => {
  const m = stored(lab, id);
  return inspectMessage({
    rawHead: Buffer.from('From: a@lab.local\r\nTo: b@example.test\r\nSubject: hi\r\n\r\nbody\r\n'),
    from: { address: m.from_addr, name: m.from_name },
    html: null,
    attachments: [],
    message: m,
    events: lab.db.getEventsForMessage(id),
  }).route;
};
const mentionsTls = (route) => /TLSv|ESMTP over/.test(JSON.stringify(route)) || route.some((h) => h.tls);

test('failed before the gateway was given anything (pin mismatch): no TLS is stored or shown', async (t) => {
  const { gw, lab, delivery } = await setup(t, {}, { relay_tls: 'required', relay_tls_verify: 'pin' });
  assert.equal((await testRelay(lab.db)).pin.status, 'pinned');
  gw.swapCert(certs.selfSigned2);
  const r = await send(delivery);
  const m = stored(lab, r.id);
  assert.equal(m.relay_status, 'failed');
  assert.ok(m.relay_detail.includes('Nothing was sent'));
  assert.equal(m.relay_tls, null);
  assert.equal(gw.received.length, 0);
  assert.equal(mentionsTls(routeOf(lab, r.id)), false);
});

test('failed after the gateway got the envelope (recipient refused): the TLS facts stay on the message and its hop', async (t) => {
  const { lab, delivery } = await setup(t, { reject: true }, { relay_tls: 'required' });
  const r = await send(delivery);
  const m = stored(lab, r.id);
  assert.equal(m.relay_status, 'failed');
  assert.equal(parseTlsRecord(m.relay_tls).tls, true);
  assert.equal(mentionsTls(routeOf(lab, r.id)), true);
});

test('Required, plain gateway: the failed message and its hop show nothing about TLS', async (t) => {
  const { lab, delivery } = await setup(t, { starttls: false }, { relay_tls: 'required' });
  const r = await send(delivery);
  assert.equal(stored(lab, r.id).relay_tls, null);
  assert.equal(mentionsTls(routeOf(lab, r.id)), false);
});

// ---------- mail coming back from the gateway ----------

const back = (delivery, tls) =>
  delivery.deliverRaw(mail('a@lab.local', 'c@lab.local', 'back'), {
    envelopeFrom: 'a@lab.local',
    envelopeRecipients: ['c@lab.local'],
    fromGateway: true,
    ...(tls === undefined ? {} : { tls }),
  });

test('returned mail: tls given is stored and logged; absent is exactly today', async (t) => {
  const { lab, delivery, logs } = await setup(t);
  const plain = await back(delivery);
  assert.equal(stored(lab, plain.id).relay_tls, null);
  assert.equal(logs.at(-1), 'relay: 127.0.0.1 returned a message from a@lab.local for c@lab.local');

  const used = await back(delivery, { used: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384' });
  const u = stored(lab, used.id);
  assert.deepEqual(parseTlsRecord(u.relay_tls), { tls: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384' });
  assert.equal(logs.at(-1), 'relay: 127.0.0.1 returned a message from a@lab.local for c@lab.local over TLSv1.3 (TLS_AES_256_GCM_SHA384)');

  const clear = await back(delivery, { used: false });
  assert.deepEqual(parseTlsRecord(stored(lab, clear.id).relay_tls), { tls: false });
  assert.equal(logs.at(-1), 'relay: 127.0.0.1 returned a message from a@lab.local for c@lab.local in the clear');

  const nul = await back(delivery, null);
  assert.equal(stored(lab, nul.id).relay_tls, null);
});

test('an imported message has no TLS record and was never relayed', async (t) => {
  const { lab, delivery, logs } = await setup(t, {}, { relay_tls: 'opportunistic' });
  const res = await importBuffer(delivery, mail('a@lab.local', 'b@example.test', 'old'), { name: 'x.eml', mailbox: 'alice@lab.local', maxSize: lab.config.maxSize });
  const row = lab.db.getMessage(res.id);
  assert.equal(row.relay_tls, null);
  assert.equal(row.relay_status, null);
  assert.deepEqual(relayLines(logs), []);
});
