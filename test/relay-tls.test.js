import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeLab } from './helpers.js';
import tls from 'node:tls';
import SMTPConnection from 'nodemailer/lib/smtp-connection';
import { makeCerts, startTlsGateway, peerCertificateOf } from './tls-fixtures.js';
import { relayConfig, relayMessage, testRelay } from '../src/relay.js';
import { describePeerCertificate, readPin } from '../src/tlsinfo.js';

/**
 * The relay client's TLS behaviour, against real local servers. The stub gateway
 * records every command it receives and whether it arrived inside TLS.
 */

const raw = Buffer.from('From: a@lab.local\r\nTo: b@example.test\r\nSubject: hi\r\n\r\nbody\r\n');
const message = { from: 'a@lab.local', to: ['b@example.test'], raw };

function useRelay(db, port, settings = {}) {
  db.setSetting('relay_enabled', '1');
  db.setSetting('relay_host', '127.0.0.1');
  db.setSetting('relay_port', String(port));
  db.setSetting('relay_local_domains', 'lab.local');
  db.setSetting('relay_timeout', '5');
  db.setSetting('smtp_name', 'tinpost.test');
  for (const [key, value] of Object.entries(settings)) db.setSetting(key, String(value));
}

/** Let the gateway see the client's last command (QUIT is sent as the client closes). */
const settle = () => new Promise((resolve) => setTimeout(resolve, 150));

// ---------- the default is the v0.9.0 conversation, byte for byte ----------

for (const withAuth of [false, true]) {
  test(`default settings: v0.9.0 command stream, login ${withAuth ? 'on' : 'off'}`, async (t) => {
    const certs = makeCerts();
    // The gateway offers STARTTLS and Tinpost must ignore it.
    const gw = await startTlsGateway({ ...certs.leaf, starttls: true, auth: withAuth ? { user: 'u', pass: 'p' } : null });
    const lab = await makeLab();
    t.after(async () => {
      await gw.close();
      await lab.cleanup();
    });
    useRelay(lab.db, gw.port, withAuth ? { relay_auth: '1', relay_user: 'u', relay_pass: 'p' } : {});

    const result = await relayMessage(relayConfig(lab.db), message);
    await settle();

    assert.deepEqual(gw.commands, [
      'EHLO tinpost.test',
      ...(withAuth ? ['AUTH PLAIN'] : []),
      'MAIL FROM:<a@lab.local>',
      'RCPT TO:<b@example.test>',
      'DATA',
    ]); // v0.9.0 closes the socket after the message without a QUIT
    assert.ok(gw.log.every((e) => !e.secure));
    assert.ok(!gw.commands.includes('STARTTLS'));
    assert.equal(gw.upgraded, 0);
    assert.deepEqual(Object.keys(result).sort(), ['accepted', 'error', 'ok', 'rejected', 'response']);
    assert.equal(result.ok, true);
    assert.equal(gw.received.length, 1);

    const probe = await testRelay(lab.db);
    assert.equal(probe.detail, `127.0.0.1:${gw.port} answered${withAuth ? ' and accepted the login for u' : ''}. No mail was sent.`);
    assert.deepEqual(Object.keys(probe).sort(), ['detail', 'ok', 'where']);
  });
}

// ---------- helpers for the TLS modes ----------

const certs = makeCerts();
const fingerprintOf = async (pair) => describePeerCertificate(await peerCertificateOf(pair)).fingerprint;

/** A lab, a stub gateway, and the relay pointed at it. */
async function setup(t, gatewayOptions = {}, settings = {}) {
  const gw = await startTlsGateway({ ...certs.selfSigned, starttls: true, ...gatewayOptions });
  const lab = await makeLab();
  t.after(async () => {
    await gw.close();
    await lab.cleanup();
  });
  useRelay(lab.db, gw.port, settings);
  return { gw, lab, config: () => relayConfig(lab.db) };
}

const LOGIN = { relay_auth: '1', relay_user: 'u', relay_pass: 'secret-pw' };
const HEAD = ['EHLO tinpost.test', 'STARTTLS', 'EHLO tinpost.test'];
const noMailCommands = (gw) => gw.commands.filter((c) => /^(MAIL|RCPT|DATA|AUTH)/.test(c));

// ---------- If offered ----------

test('If offered: a TLS gateway gets the message inside TLS, intact, with the facts reported', async (t) => {
  const { gw, config } = await setup(t, {}, { relay_tls: 'opportunistic' });
  const result = await relayMessage(config(), message);
  await settle();

  assert.equal(result.ok, true);
  assert.deepEqual(result.accepted, ['b@example.test']);
  assert.deepEqual(gw.commands, [...HEAD, 'MAIL FROM:<a@lab.local>', 'RCPT TO:<b@example.test>', 'DATA', 'QUIT']);
  assert.deepEqual(
    gw.log.map((e) => e.secure),
    [false, false, true, true, true, true, true],
  );
  assert.equal(gw.upgraded, 1);
  assert.equal(gw.received.length, 1);
  assert.ok(gw.received[0].raw.toString().includes('Subject: hi\r\n\r\nbody\r\n'));
  assert.equal(gw.received[0].secure, true);

  assert.deepEqual(Object.keys(result).sort(), ['accepted', 'error', 'ok', 'rejected', 'response', 'tls']);
  assert.equal(result.tls.offered, true);
  assert.equal(result.tls.used, true);
  assert.equal(result.tls.protocol, gw.protocol);
  assert.match(result.tls.cipher, /^[A-Z0-9_-]+$/);
  assert.equal(result.tls.cert.fingerprint, await fingerprintOf(certs.selfSigned));
  assert.equal(result.tls.cert.selfSigned, true);
});

test('If offered: a recipient the gateway refuses is reported the way the plain path reports it', async (t) => {
  const { config } = await setup(t, { reject: true }, { relay_tls: 'opportunistic' });
  const result = await relayMessage(config(), message);
  assert.equal(result.ok, false);
  assert.equal(result.tls.used, true);
  assert.match(result.error, /550|Relaying denied/);
});

test('If offered: a gateway without STARTTLS gets the message in the clear', async (t) => {
  const { gw, config } = await setup(t, { starttls: false }, { relay_tls: 'opportunistic' });
  const result = await relayMessage(config(), message);
  await settle();
  assert.equal(result.ok, true);
  assert.deepEqual(result.tls, { offered: false, used: false });
  assert.ok(!gw.commands.includes('STARTTLS'));
  assert.equal(gw.received[0].secure, false);
});

test('If offered with login on: a gateway without STARTTLS never sees the password', async (t) => {
  const { gw, config } = await setup(t, { starttls: false, auth: { user: 'u', pass: 'secret-pw' } }, { relay_tls: 'opportunistic', ...LOGIN });
  const result = await relayMessage(config(), message);
  await settle();
  assert.equal(result.ok, false);
  assert.equal(result.error, 'Login is on and the gateway did not offer STARTTLS, so the password was not sent.');
  assert.deepEqual(result.accepted, []);
  assert.deepEqual(result.rejected, ['b@example.test']);
  assert.deepEqual(noMailCommands(gw), []);
  assert.deepEqual(gw.passwords, []);
  assert.equal(JSON.stringify(result).includes('secret-pw'), false);
});

test('If offered: a handshake that breaks fails the message, sends nothing, and does not retry in the clear', async (t) => {
  const { gw, config } = await setup(t, { breakHandshake: true }, { relay_tls: 'opportunistic' });
  const result = await relayMessage(config(), message);
  await settle();
  assert.equal(result.ok, false);
  assert.match(result.error, new RegExp(`^TLS handshake with 127\\.0\\.0\\.1:${gw.port} failed: .+\\.$`));
  assert.deepEqual(result.tls, { offered: true, used: false });
  assert.deepEqual(gw.commands, ['EHLO tinpost.test', 'STARTTLS']);
  assert.equal(gw.received.length, 0);
});

// ---------- Required ----------

test('Required: a TLS gateway gets the message', async (t) => {
  const { gw, config } = await setup(t, {}, { relay_tls: 'required' });
  const result = await relayMessage(config(), message);
  assert.equal(result.ok, true);
  assert.equal(result.tls.used, true);
  assert.equal(gw.received[0].secure, true);
});

test('Required: a gateway without STARTTLS gets nothing', async (t) => {
  const { gw, config } = await setup(t, { starttls: false }, { relay_tls: 'required' });
  const result = await relayMessage(config(), message);
  await settle();
  assert.equal(result.ok, false);
  assert.equal(result.error, 'The gateway did not offer STARTTLS and TLS is required, so nothing was sent.');
  assert.deepEqual(result.tls, { offered: false, used: false });
  assert.deepEqual(noMailCommands(gw), []);
  assert.equal(gw.received.length, 0);
});

test('Required: a handshake that breaks gets nothing', async (t) => {
  const { gw, config } = await setup(t, { breakHandshake: true }, { relay_tls: 'required' });
  const result = await relayMessage(config(), message);
  await settle();
  assert.equal(result.ok, false);
  assert.match(result.error, /^TLS handshake with 127\.0\.0\.1:\d+ failed: /);
  assert.deepEqual(noMailCommands(gw), []);
  assert.equal(gw.commands.filter((c) => c.startsWith('EHLO')).length, 1);
});

test('a gateway that advertises STARTTLS and then stalls fails within the relay timeout', async (t) => {
  const { config } = await setup(t, { stallHandshake: true }, { relay_tls: 'required', relay_timeout: 1 });
  const started = Date.now();
  const result = await relayMessage(config(), message);
  assert.equal(result.ok, false);
  assert.match(result.error, /^TLS handshake with 127\.0\.0\.1:\d+ failed: /);
  assert.ok(Date.now() - started < 4000, `took ${Date.now() - started} ms`);
});

// ---------- login with TLS ----------

test('login with TLS: STARTTLS comes before AUTH, and AUTH travels inside TLS', async (t) => {
  const { gw, config } = await setup(t, { auth: { user: 'u', pass: 'secret-pw' } }, { relay_tls: 'required', ...LOGIN });
  const result = await relayMessage(config(), message);
  await settle();
  assert.equal(result.ok, true);
  assert.deepEqual(gw.commands, [...HEAD, 'AUTH PLAIN', 'MAIL FROM:<a@lab.local>', 'RCPT TO:<b@example.test>', 'DATA', 'QUIT']);
  assert.equal(gw.log.find((e) => e.line === 'STARTTLS').secure, false);
  assert.equal(gw.log.find((e) => e.line === 'AUTH PLAIN').secure, true);
  assert.deepEqual(gw.passwords, ['secret-pw']);
  assert.equal(JSON.stringify(result).includes('secret-pw'), false);
});

test('a wrong password over TLS is reported without the password', async (t) => {
  const { config } = await setup(t, { auth: { user: 'u', pass: 'other' } }, { relay_tls: 'required', ...LOGIN });
  const result = await relayMessage(config(), message);
  assert.equal(result.ok, false);
  assert.match(result.error, /535|credentials invalid/i);
  assert.equal(result.tls.used, true);
  assert.equal(JSON.stringify(result).includes('secret-pw'), false);
});

// ---------- pin ----------

const PIN_MISSING = 'Pin fingerprint is on but no certificate has been pinned. Press Test connection to pin the one the gateway presents.';

test('pin: with nothing pinned the message is refused before login and before MAIL FROM', async (t) => {
  const { gw, config } = await setup(t, { auth: { user: 'u', pass: 'secret-pw' } }, { relay_tls: 'required', relay_tls_verify: 'pin', ...LOGIN });
  const result = await relayMessage(config(), message);
  await settle();
  assert.equal(result.ok, false);
  assert.equal(result.error, PIN_MISSING);
  assert.deepEqual(gw.commands, HEAD);
  assert.deepEqual(gw.passwords, []);
  assert.equal(result.tls.used, true);
});

test('pin: Test connection pins the certificate, a send then succeeds, and a send never changes the pin', async (t) => {
  const { gw, lab, config } = await setup(t, {}, { relay_tls: 'required', relay_tls_verify: 'pin' });
  const probe = await testRelay(lab.db);
  const fp = await fingerprintOf(certs.selfSigned);
  assert.equal(probe.ok, true);
  assert.deepEqual(probe.pin, { status: 'pinned' });
  const pin = readPin(lab.db);
  assert.equal(pin.fingerprint, fp);
  assert.equal(pin.host, '127.0.0.1');
  assert.equal(pin.port, gw.port);

  const result = await relayMessage(config(), message);
  assert.equal(result.ok, true);
  assert.deepEqual(readPin(lab.db), pin);

  const again = await testRelay(lab.db);
  assert.deepEqual(again.pin, { status: 'unchanged' });
  assert.deepEqual(readPin(lab.db), pin);
});

test('pin: a different certificate at the same address is refused before login and MAIL FROM, naming both fingerprints', async (t) => {
  const first = await startTlsGateway({ ...certs.selfSigned, starttls: true });
  const lab = await makeLab();
  const port = first.port;
  let second;
  t.after(async () => {
    await first.close();
    await second?.close();
    await lab.cleanup();
  });
  useRelay(lab.db, port, { relay_tls: 'required', relay_tls_verify: 'pin', ...LOGIN });
  assert.equal((await testRelay(lab.db)).pin.status, 'pinned');
  await first.close();

  second = await startTlsGateway({ ...certs.selfSigned2, starttls: true, auth: { user: 'u', pass: 'secret-pw' }, port });
  const result = await relayMessage(relayConfig(lab.db), message);
  await settle();
  const pinned = await fingerprintOf(certs.selfSigned);
  const presented = await fingerprintOf(certs.selfSigned2);
  assert.equal(pinned.length, 95);
  assert.equal(result.ok, false);
  assert.equal(
    result.error,
    `The gateway's certificate has changed. Pinned: ${pinned} Presented: ${presented} Nothing was sent. If the change is expected, press Test connection to pin the new one.`,
  );
  // The gateway's whole conversation: nothing after the second EHLO.
  assert.deepEqual(second.commands, HEAD);
  assert.deepEqual(second.passwords, []);
  assert.equal(second.received.length, 0);

  // Test connection is how the operator re-pins, and it reports both.
  const repin = await testRelay(lab.db);
  assert.deepEqual(repin.pin, { status: 'updated', previous: pinned });
  assert.equal(readPin(lab.db).fingerprint, presented);
  assert.equal((await relayMessage(relayConfig(lab.db), message)).ok, true);
});

test('pin: changing the host or the port invalidates the pin', async (t) => {
  const { gw, lab, config } = await setup(t, {}, { relay_tls: 'required', relay_tls_verify: 'pin' });
  const other = await startTlsGateway({ ...certs.selfSigned, starttls: true });
  t.after(() => other.close());
  assert.equal((await testRelay(lab.db)).pin.status, 'pinned');

  lab.db.setSetting('relay_port', String(other.port));
  assert.equal((await relayMessage(config(), message)).error, PIN_MISSING);
  lab.db.setSetting('relay_port', String(gw.port));
  assert.equal((await relayMessage(config(), message)).ok, true);

  lab.db.setSetting('relay_host', 'localhost');
  assert.equal((await relayMessage(config(), message)).error, PIN_MISSING);
});

// ---------- full check ----------

const FULL = { relay_tls: 'required', relay_tls_verify: 'full' };
const fullConfig = (config, ca = certs.ca.cert) => ({ ...config(), ca });
const failedFull = (reason) => `The gateway's certificate failed the full check: ${reason}. Nothing was sent.`;

test('full: a CA-signed certificate with the right name passes', async (t) => {
  const { gw, config } = await setup(t, certs.leaf, FULL);
  const result = await relayMessage(fullConfig(config), message);
  assert.equal(result.ok, true);
  assert.equal(result.tls.cert.issuer, 'Tinpost Test CA');
  assert.equal(gw.received.length, 1);
});

test('full: a certificate for another name is refused', async (t) => {
  const { gw, config } = await setup(t, certs.wrongName, FULL);
  const result = await relayMessage(fullConfig(config), message);
  assert.equal(result.error, failedFull('the certificate is not valid for 127.0.0.1'));
  assert.deepEqual(noMailCommands(gw), []);
});

test('full: a self-signed certificate is refused', async (t) => {
  const { gw, config } = await setup(t, certs.selfSigned, FULL);
  const result = await relayMessage(fullConfig(config), message);
  assert.equal(result.error, failedFull('the certificate is self-signed'));
  assert.deepEqual(noMailCommands(gw), []);
});

test('full: a certificate from a CA this machine does not trust is refused', async (t) => {
  const { gw, config } = await setup(t, certs.leaf, FULL);
  const result = await relayMessage(config(), message); // no test CA: only the machine's own trust
  assert.equal(result.error, failedFull('the certificate is signed by a CA this machine does not trust'));
  assert.deepEqual(noMailCommands(gw), []);
});

test('full: an expired certificate is refused', async (t) => {
  const { gw, config } = await setup(t, certs.expired, FULL);
  const result = await relayMessage(fullConfig(config), message);
  assert.match(result.error, /^The gateway's certificate failed the full check: the certificate has expired\. Nothing was sent\.$/);
  assert.deepEqual(noMailCommands(gw), []);
});

// ---------- Test connection ----------

test('Test connection: reports protocol, cipher, certificate and fingerprint, logs in, and sends no mail', async (t) => {
  const { gw, lab } = await setup(t, { ...certs.hostile, auth: { user: 'u', pass: 'secret-pw' } }, { relay_tls: 'required', ...LOGIN });
  const probe = await testRelay(lab.db);
  await settle();
  assert.equal(probe.ok, true);
  assert.equal(probe.login, 'tls');
  assert.equal(probe.where, `127.0.0.1:${gw.port}`);
  assert.equal(probe.tls.protocol, gw.protocol);
  assert.match(probe.tls.cipher, /^[A-Z0-9_-]+$/);
  assert.equal(probe.tls.cert.fingerprint.length, 95);
  assert.match(probe.tls.cert.validTo, /^\d{4}-\d{2}-\d{2}$/);
  // Certificate text is untrusted: markup survives for the page to escape, controls do not.
  assert.match(probe.tls.cert.subject, /<script>/);
  assert.doesNotMatch(probe.tls.cert.subject, /[\x00-\x1f]/);
  assert.equal(probe.pin, undefined);
  assert.deepEqual(gw.commands, [...HEAD, 'AUTH PLAIN', 'QUIT']);
  assert.equal(JSON.stringify(probe).includes('secret-pw'), false);
});

test('Test connection: login none when login is off, and the plain gateway is reported as unencrypted', async (t) => {
  const { lab: tlsLab } = await setup(t, {}, { relay_tls: 'opportunistic' });
  const probe = await testRelay(tlsLab.db);
  assert.equal(probe.login, 'none');
  assert.equal(probe.tls.used, true);

  const { gw, lab } = await setup(t, { starttls: false }, { relay_tls: 'opportunistic' });
  const plain = await testRelay(lab.db);
  await settle();
  assert.equal(plain.ok, true);
  assert.deepEqual(plain.tls, { offered: false, used: false });
  assert.deepEqual(gw.commands, ['EHLO tinpost.test', 'QUIT']);
});

test('Test connection: Required against a gateway without STARTTLS fails with the exact sentence', async (t) => {
  const { lab } = await setup(t, { starttls: false }, { relay_tls: 'required' });
  const probe = await testRelay(lab.db);
  assert.equal(probe.ok, false);
  assert.equal(probe.error, 'The gateway did not offer STARTTLS and TLS is required, so nothing was sent.');
});

test('Test connection: a failure after the handshake still carries the certificate fingerprint', async (t) => {
  const { lab } = await setup(t, { auth: { user: 'u', pass: 'other' } }, { relay_tls: 'required', ...LOGIN });
  const probe = await testRelay(lab.db);
  assert.equal(probe.ok, false);
  assert.equal(probe.tls.cert.fingerprint, await fingerprintOf(certs.selfSigned));
  assert.match(probe.error, /^Could not use 127\.0\.0\.1:\d+: /);
  assert.equal(JSON.stringify(probe).includes('secret-pw'), false);
});

test('Test connection: pin mode never pins a gateway that sent no certificate worth pinning (plain)', async (t) => {
  const { lab } = await setup(t, { starttls: false }, { relay_tls: 'opportunistic', relay_tls_verify: 'pin' });
  const probe = await testRelay(lab.db);
  assert.equal(probe.ok, true);
  assert.equal(probe.pin, undefined);
  assert.equal(readPin(lab.db), null);
});

// ---------- the private socket nodemailer exposes ----------

test('guard: SMTPConnection keeps the upgraded TLS socket in _socket, and the relay client reads it', async (t) => {
  const gw = await startTlsGateway({ ...certs.selfSigned, starttls: true });
  t.after(() => gw.close());
  const connection = new SMTPConnection({ host: '127.0.0.1', port: gw.port, secure: false, tls: { rejectUnauthorized: false, minVersion: 'TLSv1.2' } });
  connection.on('error', () => {});
  assert.ok('_socket' in connection, 'nodemailer renamed or removed SMTPConnection._socket: the relay client reads it after STARTTLS');
  await new Promise((resolve, reject) => {
    connection.once('error', reject);
    connection.connect(resolve);
  });
  t.after(() => connection.close());
  assert.equal(connection.secure, true);
  assert.ok(connection._socket instanceof tls.TLSSocket, 'after STARTTLS and the second EHLO, connection._socket is no longer a tls.TLSSocket');
  assert.equal(typeof connection._socket.getPeerCertificate, 'function');
  assert.equal(connection._socket.getProtocol(), gw.protocol);
  const { tlsSocketOf } = await import('../src/relay-tls.js');
  assert.equal(tlsSocketOf(connection), connection._socket);
  assert.throws(() => tlsSocketOf({ _socket: {} }), /no longer exposes the upgraded TLS socket/);
  assert.throws(() => tlsSocketOf({}), /no longer exposes the upgraded TLS socket/);
});
