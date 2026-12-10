import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import { utimesSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeLab } from './helpers.js';
import { Delivery } from '../src/delivery.js';
import { makeCerts } from './tls-fixtures.js';
import { createSmtpServer } from '../src/smtp.js';
import { loadServerTls } from '../src/tlsinfo.js';
import { parseTlsRecord } from '../src/tlsinfo.js';

/**
 * Inbound STARTTLS, offered only to the gateway.
 *
 * The listener is dual stack. The gateway is 127.0.0.1 (it arrives as
 * ::ffff:127.0.0.1 and is normalised by isFromGateway); the lab sender connects
 * from ::1, so the two are different addresses on a stock macOS loopback.
 */

const GATEWAY = '127.0.0.1';
const LAB = '::1';

function makeLogger() {
  const lines = [];
  return { lines, info: (m) => lines.push(m), error: (m) => lines.push(m) };
}

async function startLab(t, { settings = {}, logger = makeLogger() } = {}) {
  const lab = await makeLab({ host: '::' });
  lab.db.setSetting('relay_enabled', '1');
  lab.db.setSetting('relay_host', '127.0.0.1');
  lab.db.setSetting('relay_return_hosts', '127.0.0.1');
  for (const [k, v] of Object.entries(settings)) lab.db.setSetting(k, String(v));
  // Delivery logs through the same logger, so the returned-mail line can be read.
  const delivery = new Delivery({ db: lab.db, blobs: lab.blobs, maxSize: lab.config.maxSize, scanner: lab.scanner, logger, timeline: lab.timeline });
  const smtp = createSmtpServer({ ...lab, delivery, logger });
  await smtp.listen();
  const port = smtp.address().port;
  t.after(async () => {
    await smtp.close();
    await lab.cleanup();
  });
  return { ...lab, smtp, port, logger };
}

/** A raw SMTP client that can read replies and upgrade to TLS. */
async function connect(port, host, { ca } = {}) {
  let socket = net.connect(port, host);
  let buf = '';
  const waiters = [];
  const attach = (s) => {
    s.on('data', (d) => {
      buf += d;
      for (const w of [...waiters]) w();
    });
    s.on('error', () => {});
  };
  attach(socket);
  const wait = (pred) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timed out; got ${JSON.stringify(buf)}`)), 5000);
      const check = () => {
        const out = pred();
        if (out) {
          clearTimeout(timer);
          waiters.splice(waiters.indexOf(check), 1);
          resolve(out);
        }
      };
      waiters.push(check);
      check();
    });
  // A reply is complete at a line whose fourth character is a space.
  const reply = () =>
    wait(() => {
      const m = buf.match(/^(?:\d{3}-.*\r\n)*\d{3} .*\r\n/);
      if (!m) return null;
      buf = buf.slice(m[0].length);
      return m[0];
    });
  const client = {
    greeting: await reply(),
    async cmd(line) {
      socket.write(`${line}\r\n`);
      return reply();
    },
    async startTls() {
      const r = await client.cmd('STARTTLS');
      if (!r.startsWith('220')) return r;
      const raw = socket;
      raw.removeAllListeners('data');
      socket = tls.connect({ socket: raw, ca, servername: 'localhost' });
      attach(socket);
      await new Promise((res, rej) => {
        socket.once('secure', res);
        socket.once('error', rej);
      });
      return r;
    },
    get socket() {
      return socket;
    },
    close() {
      socket.destroy();
    },
  };
  return client;
}

const message = ['From: a@corp.test', 'To: b@lab.local', 'Subject: hi', '', 'body', ''].join('\r\n');

async function send(client) {
  assert.match(await client.cmd('MAIL FROM:<a@corp.test>'), /^250/);
  assert.match(await client.cmd('RCPT TO:<b@lab.local>'), /^250/);
  assert.match(await client.cmd('DATA'), /^354/);
  return client.cmd(`${message}\r\n.`);
}

/** Certificate and key on disk, with a controllable modification time. */
function writePair(dir, pair, { name = 'gw', mtime } = {}) {
  const cert = join(dir, `${name}.crt`);
  const key = join(dir, `${name}.key`);
  writeFileSync(cert, pair.cert);
  writeFileSync(key, pair.key);
  if (mtime) {
    utimesSync(cert, mtime, mtime);
    utimesSync(key, mtime, mtime);
  }
  return { cert, key };
}

function withDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'tinpost-starttls-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// ---- the default conversation: byte-identical to v0.9.0 -------------------------

test('default: the greeting and EHLO reply are exactly those of v0.9.0, AUTH on', async (t) => {
  const lab = await startLab(t, { settings: { smtp_auth: 1 } });
  const c = await connect(lab.port, LAB);
  assert.equal(c.greeting, '220 tinpost ESMTP Tinpost lab mail server\r\n');
  assert.equal(
    await c.cmd('EHLO x.test'),
    '250-tinpost Nice to meet you, [::1]\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250-AUTH PLAIN LOGIN CRAM-MD5 XOAUTH2\r\n250 SIZE 26214400\r\n',
  );
  c.close();
});

test('default: the EHLO reply is exactly that of v0.9.0, AUTH off', async (t) => {
  const lab = await startLab(t, { settings: { smtp_auth: 0 } });
  const c = await connect(lab.port, LAB);
  assert.equal(
    await c.cmd('EHLO x.test'),
    '250-tinpost Nice to meet you, [::1]\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 SIZE 26214400\r\n',
  );
  c.close();
});

test('default: the gateway sees the same EHLO as everyone, and STARTTLS is refused', async (t) => {
  const lab = await startLab(t, { settings: { smtp_auth: 0 } });
  const c = await connect(lab.port, GATEWAY);
  assert.doesNotMatch(await c.cmd('EHLO x.test'), /STARTTLS/);
  assert.match(await c.cmd('STARTTLS'), /^50\d/);
  c.close();
});

// ---- the loader ---------------------------------------------------------------

test('loadServerTls: a matching pair loads; the result never carries file contents in a reason', (t) => {
  const dir = withDir(t);
  const files = writePair(dir, makeCerts().leaf);
  const ok = loadServerTls(files.cert, files.key);
  assert.equal(ok.ok, true);
  assert.match(ok.cert, /BEGIN CERTIFICATE/);
  assert.match(ok.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.equal(typeof ok.subject, 'string');
  assert.match(ok.validTo, /^\d{4}-\d{2}-\d{2}$/);

  const mismatch = loadServerTls(files.cert, writePair(dir, makeCerts().selfSigned, { name: 'other' }).key);
  assert.deepEqual(mismatch, { ok: false, reason: 'the key does not match the certificate' });

  const missing = loadServerTls(join(dir, 'nope.crt'), files.key);
  assert.equal(missing.ok, false);
  assert.match(missing.reason, /^cannot read .*nope\.crt: ENOENT$/);

  writeFileSync(join(dir, 'junk.crt'), 'not a certificate');
  const junk = loadServerTls(join(dir, 'junk.crt'), files.key);
  assert.equal(junk.ok, false);
  assert.match(junk.reason, /^no certificate found in /);
  assert.doesNotMatch(junk.reason, /not a certificate/);

  assert.equal(loadServerTls('', '').ok, false);
});

test('loadServerTls: cached until a file changes', (t) => {
  const dir = withDir(t);
  const files = writePair(dir, makeCerts().leaf, { mtime: new Date(1_700_000_000_000) });
  const a = loadServerTls(files.cert, files.key);
  assert.equal(loadServerTls(files.cert, files.key), a, 'same object while nothing changed');
  writePair(dir, makeCerts().selfSigned, { mtime: new Date(1_700_000_100_000) });
  const b = loadServerTls(files.cert, files.key);
  assert.notEqual(b, a);
  assert.notEqual(b.fingerprint, a.fingerprint);
});

// ---- STARTTLS to the gateway only ----------------------------------------------

async function withCert(t, extra = {}) {
  const dir = withDir(t);
  const certs = makeCerts();
  const files = writePair(dir, certs.leaf);
  const lab = await startLab(t, {
    settings: { smtp_starttls: 1, smtp_tls_cert: files.cert, smtp_tls_key: files.key, smtp_auth: 0, ...extra },
  });
  return { ...lab, dir, certs, files };
}

test('the gateway is offered STARTTLS, upgrades, and its mail is stored with the TLS facts', async (t) => {
  const lab = await withCert(t);
  const c = await connect(lab.port, GATEWAY, { ca: makeCerts().ca.cert });
  assert.match(await c.cmd('EHLO gw.test'), /250-STARTTLS\r\n/);
  assert.match(await c.startTls(), /^220/);
  assert.equal(c.socket.encrypted, true);
  assert.doesNotMatch(await c.cmd('EHLO gw.test'), /STARTTLS/, 'not offered again once secure');
  assert.match(await send(c), /^250/);
  c.close();

  const row = lab.db.getMessage(1);
  assert.equal(row.relay_status, 'returned');
  const rec = parseTlsRecord(row.relay_tls);
  assert.equal(rec.tls, true);
  assert.match(rec.protocol, /^TLSv1\.[23]$/);
  assert.ok(rec.cipher);
  assert.ok(lab.logger.lines.some((l) => /returned a message from a@corp\.test .* over TLSv1\.[23] \(/.test(l)), lab.logger.lines.join('\n'));
});

test('the gateway that does not upgrade is recorded as sent in the clear', async (t) => {
  const lab = await withCert(t);
  const c = await connect(lab.port, GATEWAY);
  await c.cmd('EHLO gw.test');
  assert.match(await send(c), /^250/);
  c.close();
  const row = lab.db.getMessage(1);
  assert.equal(row.relay_status, 'returned');
  assert.deepEqual(parseTlsRecord(row.relay_tls), { tls: false });
  assert.ok(lab.logger.lines.some((l) => /returned a message .* in the clear/.test(l)));
});

test('a lab sender never sees STARTTLS, and is refused when it tries anyway', async (t) => {
  const lab = await withCert(t);
  const c = await connect(lab.port, LAB);
  assert.doesNotMatch(await c.cmd('EHLO lab.test'), /STARTTLS/);
  assert.match(await c.cmd('STARTTLS'), /^50\d/);
  assert.equal(c.socket.encrypted, undefined);
  // Plain SMTP carries on afterwards.
  assert.match(await send(c), /^250/);
  c.close();
  const row = lab.db.getMessage(1);
  assert.equal(row.relay_tls, null, 'a non-gateway message records no TLS facts');
});

test('a lab sender and the gateway connected at once, EHLOs interleaved', async (t) => {
  const lab = await withCert(t);
  const gw1 = await connect(lab.port, GATEWAY);
  const lab1 = await connect(lab.port, LAB);
  const gw2 = await connect(lab.port, GATEWAY);
  const lab2 = await connect(lab.port, LAB);

  const out = [];
  out.push(await gw1.cmd('EHLO a'));
  out.push(await lab1.cmd('EHLO b'));
  out.push(await lab2.cmd('EHLO c'));
  out.push(await gw2.cmd('EHLO d'));
  assert.match(out[0], /STARTTLS/);
  assert.doesNotMatch(out[1], /STARTTLS/);
  assert.doesNotMatch(out[2], /STARTTLS/);
  assert.match(out[3], /STARTTLS/);
  assert.match(await lab1.cmd('STARTTLS'), /^50\d/);
  assert.match(await lab2.cmd('STARTTLS'), /^50\d/);
  assert.match(await gw1.cmd('STARTTLS'), /^220/);
  // A later lab EHLO is still clean after the gateway has upgraded.
  assert.doesNotMatch(await lab1.cmd('EHLO again'), /STARTTLS/);
  for (const c of [gw1, lab1, gw2, lab2]) c.close();
});

test('a connection that opens before the setting is turned on stays plain, and later ones are offered it', async (t) => {
  const lab = await withCert(t, { smtp_starttls: 0 });
  const early = await connect(lab.port, GATEWAY);
  lab.db.setSetting('smtp_starttls', '1');
  const late = await connect(lab.port, GATEWAY);
  assert.doesNotMatch(await early.cmd('EHLO a'), /STARTTLS/);
  assert.match(await late.cmd('EHLO b'), /STARTTLS/);
  early.close();
  late.close();
});

test('guard: STARTTLS works through the connection\'s own _isSupported, and only on the gateway connection', async (t) => {
  const lab = await withCert(t);
  const gw = await connect(lab.port, GATEWAY);
  const sender = await connect(lab.port, LAB);
  await gw.cmd('EHLO a');
  await sender.cmd('EHLO b');

  const byRemote = (re) => [...lab.smtp.server.connections].find((c) => re.test(c.remoteAddress));
  const gwConn = byRemote(/127\.0\.0\.1$/);
  const labConn = byRemote(/^::1$/);
  assert.ok(gwConn && labConn, 'both connections are live on the server');

  // The library still has a method to consult, and it is the instance's own.
  assert.equal(typeof gwConn._isSupported, 'function');
  assert.equal(typeof labConn._isSupported, 'function');
  assert.ok(Object.hasOwn(gwConn, '_isSupported'), 'the gateway connection carries the override itself');
  assert.ok(!Object.hasOwn(labConn, '_isSupported'), 'the lab connection runs the library method');

  // The override is what makes STARTTLS appear: STARTTLS stays disabled server-wide.
  assert.ok(lab.smtp.server.options.disabledCommands.includes('STARTTLS'));
  assert.equal(gwConn._isSupported('STARTTLS'), true);
  assert.equal(labConn._isSupported('STARTTLS'), false);
  assert.equal(Object.getPrototypeOf(gwConn)._isSupported.call(gwConn, 'STARTTLS'), false, 'the prototype is untouched');

  // And it is consulted for both the advertisement and the command.
  const asked = [];
  const real = gwConn._isSupported;
  gwConn._isSupported = function (cmd) {
    asked.push(String(cmd).toUpperCase());
    return real.call(this, cmd);
  };
  assert.match(await gw.cmd('EHLO again'), /STARTTLS/);
  assert.ok(asked.includes('STARTTLS'), 'EHLO consults _isSupported for STARTTLS');
  gwConn._isSupported = () => false; // swap the override out: no STARTTLS in EHLO, and the command is refused
  assert.doesNotMatch(await gw.cmd('EHLO third'), /STARTTLS/);
  assert.match(await gw.cmd('STARTTLS'), /^50\d/);
  gw.close();
  sender.close();
});

// ---- a certificate that cannot be used --------------------------------------------

test('a bad certificate path: STARTTLS not offered, plain SMTP works for the gateway, one log line', async (t) => {
  const dir = withDir(t);
  const lab = await startLab(t, { settings: { smtp_starttls: 1, smtp_tls_cert: join(dir, 'missing.crt'), smtp_tls_key: join(dir, 'missing.key'), smtp_auth: 0 } });
  for (let i = 0; i < 3; i++) {
    const c = await connect(lab.port, GATEWAY);
    assert.doesNotMatch(await c.cmd('EHLO gw'), /STARTTLS/);
    assert.match(await c.cmd('STARTTLS'), /^50\d/);
    c.close();
  }
  const c = await connect(lab.port, GATEWAY);
  await c.cmd('EHLO gw');
  assert.match(await send(c), /^250/);
  c.close();
  const notes = lab.logger.lines.filter((l) => l.startsWith('relay: not offering STARTTLS to the gateway: '));
  assert.equal(notes.length, 1, notes.join('\n'));
  assert.match(notes[0], /cannot read .*missing\.crt: ENOENT/);
  assert.equal(lab.db.getMessage(1).relay_tls, '{"tls":false}');
});

test('a key that does not match the certificate: not offered, reason logged once', async (t) => {
  const dir = withDir(t);
  const cert = writePair(dir, makeCerts().leaf, { name: 'a' });
  const other = writePair(dir, makeCerts().selfSigned, { name: 'b' });
  const lab = await startLab(t, { settings: { smtp_starttls: 1, smtp_tls_cert: cert.cert, smtp_tls_key: other.key, smtp_auth: 0 } });
  for (let i = 0; i < 2; i++) {
    const c = await connect(lab.port, GATEWAY);
    assert.doesNotMatch(await c.cmd('EHLO gw'), /STARTTLS/);
    c.close();
  }
  const notes = lab.logger.lines.filter((l) => l.startsWith('relay: not offering STARTTLS'));
  assert.deepEqual(notes, ['relay: not offering STARTTLS to the gateway: the key does not match the certificate']);
});

test('a renewed certificate file is picked up without a restart, and the new reason is logged once', async (t) => {
  const lab = await withCert(t);
  const certs = makeCerts();

  const first = await connect(lab.port, GATEWAY, { ca: certs.ca.cert });
  await first.cmd('EHLO gw');
  await first.startTls();
  const fp1 = first.socket.getPeerCertificate().fingerprint256;
  first.close();

  // Renew: a different certificate under the same names, with a newer mtime.
  writePair(lab.dir, certs.selfSigned, { mtime: new Date(Date.now() + 60_000) });
  const second = await connect(lab.port, GATEWAY);
  await second.cmd('EHLO gw');
  const raw = second.socket;
  assert.match(await second.cmd('STARTTLS'), /^220/);
  const sock = tls.connect({ socket: raw, rejectUnauthorized: false, servername: 'localhost' });
  await new Promise((res) => sock.once('secure', res));
  assert.notEqual(sock.getPeerCertificate().fingerprint256, fp1);
  sock.destroy();

  // Break it: the same files now disagree. Not offered; one line however many connect.
  writePair(lab.dir, { cert: certs.selfSigned.cert, key: certs.leaf.key }, { mtime: new Date(Date.now() + 120_000) });
  for (let i = 0; i < 3; i++) {
    const c = await connect(lab.port, GATEWAY);
    assert.doesNotMatch(await c.cmd('EHLO gw'), /STARTTLS/);
    c.close();
  }
  assert.equal(lab.logger.lines.filter((l) => l.startsWith('relay: not offering STARTTLS')).length, 1);

  // Fix it again: offered again with no further noise.
  writePair(lab.dir, certs.leaf, { mtime: new Date(Date.now() + 180_000) });
  const again = await connect(lab.port, GATEWAY);
  assert.match(await again.cmd('EHLO gw'), /STARTTLS/);
  again.close();
});

test('with the setting on but the gateway feature disabled, nobody is offered STARTTLS', async (t) => {
  const lab = await withCert(t, { relay_enabled: 0 });
  const c = await connect(lab.port, GATEWAY);
  assert.doesNotMatch(await c.cmd('EHLO gw'), /STARTTLS/);
  c.close();
});
