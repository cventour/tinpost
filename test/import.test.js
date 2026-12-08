import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, rm, readdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SMTPServer } from 'smtp-server';
import { makeLab, useIcap, eml } from './helpers.js';
import { startIcapStub } from './icap-stub.js';
import { ImportRejected } from '../src/delivery.js';
import { checkRfc822 } from '../src/parse.js';
import { importBuffer, runImport } from '../src/import.js';
import { createWebServer } from '../src/web/server.js';
import { Db } from '../src/db.js';
import { loadConfig } from '../src/config.js';

const quiet = { info() {}, error() {} };
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');
const asAlice = { cookie: 'mb_addr=alice@lab.local' };

/** A sample as a gateway would save it: deliberately odd bytes (LF endings, odd header case, trailing spaces). */
const SAMPLE = Buffer.from(
  [
    'Return-Path: <bounce@evil.test>',
    'Received: from mail.evil.test ([203.0.113.9]) by mx.corp.test; Mon, 12 Jan 2026 09:30:00 +0000',
    'from: "Bob" <bob@corp.test>',
    'TO: carol@other.test, alice@lab.local',
    'Cc: dave@lab.local',
    'Subject: Your parcel is waiting   ',
    'Date: Mon, 12 Jan 2026 09:29:00 +0000',
    'Message-ID: <abc123@evil.test>',
    '',
    'Click http://evil.test/pay now.  ',
    '',
  ].join('\n'),
);

const withAttachment = (data = Buffer.from('MZ\x90\x00 pretend exe')) =>
  eml([
    'From: bob@corp.test', 'To: alice@lab.local', 'Subject: Invoice', 'Date: Mon, 12 Jan 2026 09:29:00 +0000',
    'MIME-Version: 1.0', 'Content-Type: multipart/mixed; boundary="B"', '',
    '--B', 'Content-Type: text/plain', '', 'see attached',
    '--B', 'Content-Type: application/octet-stream', 'Content-Disposition: attachment; filename="invoice.exe"',
    'Content-Transfer-Encoding: base64', '', data.toString('base64'),
    '--B--', '',
  ]);

const MSG_FILE = Buffer.concat([Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]), Buffer.alloc(512)]);

async function withWeb(t, labOptions) {
  const lab = await makeLab(labOptions);
  const web = await createWebServer({ ...lab, config: lab.config, logger: quiet });
  t.after(async () => {
    await web.close();
    await lab.cleanup();
  });
  return { ...lab, app: web.app };
}

/** A gateway that only counts how many times anyone connects. */
async function startCountingGateway() {
  const seen = { connections: 0, messages: 0 };
  const server = new SMTPServer({
    disabledCommands: ['AUTH', 'STARTTLS'],
    authOptional: true,
    logger: false,
    onConnect(session, cb) {
      seen.connections += 1;
      cb();
    },
    onData(stream, session, cb) {
      seen.messages += 1;
      stream.resume();
      stream.on('end', () => cb());
    },
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { seen, port: server.server.address().port, close: () => new Promise((r) => server.close(r)) };
}

function useRelay(db, port) {
  db.setSetting('relay_enabled', '1');
  db.setSetting('relay_host', '127.0.0.1');
  db.setSetting('relay_port', String(port));
  db.setSetting('relay_local_domains', 'lab.local');
  db.setSetting('relay_timeout', '5');
}

async function deadPort() {
  const probe = net.createServer();
  await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

function multipartBody(parts) {
  const boundary = '----tinpostIMPORT';
  const chunks = [];
  for (const p of parts) {
    if (p.filename === undefined) {
      chunks.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${p.name}"\r\n\r\n${p.value}\r\n`));
    } else {
      chunks.push(
        Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${p.name ?? 'files'}"; filename="${p.filename}"\r\nContent-Type: message/rfc822\r\n\r\n`),
        p.content,
        Buffer.from('\r\n'),
      );
    }
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`));
  return { payload: Buffer.concat(chunks), headers: { 'content-type': `multipart/form-data; boundary=${boundary}` } };
}

// ---------- the RFC 822 check ----------

test('checkRfc822 goes by content, not by name', () => {
  assert.equal(checkRfc822(SAMPLE), null);
  assert.equal(checkRfc822(Buffer.from('Subject: x\r\n\r\nbody')), null);
  assert.equal(checkRfc822(Buffer.alloc(0)), 'empty file');
  assert.equal(checkRfc822(MSG_FILE), 'not RFC 822 (Outlook .msg)');
  for (const bad of ['just some text\n\nwith a blank line', '%PDF-1.7\n\n1 0 obj', '<html><body>hi</body></html>', 'http://evil.test/x\n\nbody', 'Subject: no blank line at all']) {
    assert.match(checkRfc822(Buffer.from(bad)), /^not RFC 822/, bad);
  }
  assert.match(checkRfc822(Buffer.from([0, 1, 2, 3, 250, 251, 252, 10, 10])), /^not RFC 822/);
});

// ---------- the store ----------

test('an import is stored byte for byte and downloads with the same SHA-256', async (t) => {
  const lab = await withWeb(t);
  const out = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local', sourceName: 'case-0712.eml' });
  const row = lab.db.getMessage(out.id);

  assert.equal(row.raw_hash, sha256(SAMPLE));
  assert.equal(sha256(await lab.blobs.read(row.raw_hash)), sha256(SAMPLE));
  assert.equal(row.origin, 'import');
  assert.equal(row.size_bytes, SAMPLE.length);

  const dl = await lab.app.inject({ url: `/mail/${out.id}/raw?download=1`, headers: asAlice });
  assert.equal(dl.statusCode, 200);
  assert.equal(sha256(dl.rawPayload), sha256(SAMPLE));
});

test('only the chosen mailbox receives it; the headers stay for display', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  const out = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local' });

  assert.deepEqual(out.icap, null);
  assert.equal(lab.db.canAccess('alice@lab.local', out.id), true);
  for (const other of ['carol@other.test', 'dave@lab.local', 'bob@corp.test']) {
    assert.equal(lab.db.canAccess(other, out.id), false, `${other} must not see it`);
    assert.equal(lab.db.listInbox(other).length, 0);
    assert.equal(lab.db.listSent(other).length, 0);
  }
  const shown = lab.db.getRecipients(out.id).map((r) => `${r.address}:${r.kind}:${r.delivered}`).sort();
  assert.deepEqual(shown, ['alice@lab.local:to:1', 'carol@other.test:to:0', 'dave@lab.local:cc:0']);
});

test('a mailbox the headers do not name is added as bcc', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  const out = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'analyst@lab.local' });
  const r = lab.db.getRecipients(out.id).find((x) => x.address === 'analyst@lab.local');
  assert.equal(r.kind, 'bcc');
  assert.equal(r.delivered, 1);
  assert.equal(lab.db.canAccess('alice@lab.local', out.id), false);
});

test('an import emits one message event, for the chosen mailbox only', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  const heard = [];
  lab.delivery.on('message', (m) => heard.push(m));
  await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local' });
  assert.equal(heard.length, 1);
  assert.deepEqual(heard[0].addresses, ['alice@lab.local']);
});

test('keep date: the message date is its own Date header, or now when asked', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  const kept = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local' });
  assert.equal(lab.db.getMessage(kept.id).date_utc, '2026-01-12T09:29:00.000Z');

  const before = Date.now();
  const now = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local', keepDate: false });
  const m = lab.db.getMessage(now.id);
  assert.ok(Date.parse(m.date_utc) >= before - 1000);
  assert.ok(Date.parse(m.received_at) >= before - 1000, 'received_at is always now');

  const undated = await lab.delivery.deliverImported(Buffer.from('Subject: no date\n\nhi\n'), { mailbox: 'alice@lab.local' });
  assert.ok(Date.parse(lab.db.getMessage(undated.id).date_utc) >= before - 1000, 'no Date header falls back to now');
  assert.equal(lab.db.getMessage(kept.id).received_at >= '2026-12', true);
});

test('unread: imports are unread unless asked otherwise', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local' });
  assert.equal(lab.db.unreadCount('alice@lab.local'), 1);
  await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local', unread: false });
  assert.equal(lab.db.unreadCount('alice@lab.local'), 1, 'the second one is already read');
});

test('the Timeline records an import as imported, via import, with the source name', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  const out = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local', sourceName: 'case-0712-o365.eml', sourceIp: '::ffff:10.0.0.5' });
  const [e] = lab.db.getEventsForMessage(out.id);
  assert.equal(e.kind, 'imported');
  assert.equal(e.via, 'import');
  assert.equal(e.open_as, 'alice@lab.local');
  assert.equal(e.source_ip, '10.0.0.5');
  assert.equal(e.relay, null);
  assert.equal(e.response, 'Imported from case-0712-o365.eml');
  assert.equal(e.to_addrs, 'alice@lab.local');
});

test('the Timeline To column lists only the mailbox an import went into, and the message page keeps the header recipients', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  // SAMPLE names carol@other.test, alice@lab.local and dave@lab.local in its headers.
  const out = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'dave@lab.local' });
  const [e] = lab.db.getEventsForMessage(out.id);
  assert.equal(e.to_addrs, 'dave@lab.local');
  const shown = lab.db.getRecipients(out.id).map((r) => r.address).sort();
  assert.deepEqual(shown, ['alice@lab.local', 'carol@other.test', 'dave@lab.local']);
});

test('a hostile source name is neutralised in the Timeline record', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  const out = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local', sourceName: '../../etc/pass\r\nwd\u0001.eml' });
  const [e] = lab.db.getEventsForMessage(out.id);
  assert.equal(e.response, 'Imported from passwd.eml');
});

// ---------- never relayed ----------

test('with the relay on and addresses crossing the domain boundary, an import goes nowhere', async (t) => {
  const lab = await withWeb(t);
  const gateway = await startCountingGateway();
  t.after(() => gateway.close());
  useRelay(lab.db, gateway.port);

  // Sample from a local sender to an outside address, and the reverse, and one already stamped as relayed.
  const crossing = [
    SAMPLE,
    eml(['From: alice@lab.local', 'To: zed@outside.test', 'Subject: out', '', 'x']),
    eml(['From: bob@corp.test', 'To: alice@lab.local', 'X-Tinpost-Relayed: yes', 'Received: by tinpost relay', 'Subject: stamped', '', 'x']),
  ];
  for (const raw of crossing) {
    const out = await lab.delivery.deliverImported(raw, { mailbox: 'alice@lab.local' });
    const row = lab.db.getMessage(out.id);
    assert.equal(row.raw_hash, sha256(raw), 'stored as given, with no relay footnote');
    assert.equal(row.relay_status, null);
    assert.equal(lab.db.getEventsForMessage(out.id)[0].kind, 'imported');
  }
  assert.deepEqual(gateway.seen, { connections: 0, messages: 0 });
});

// ---------- ICAP ----------

test('ICAP off (the default): no connection to a listening scanner', async (t) => {
  const lab = await makeLab();
  const stub = await startIcapStub({ verdict: 'clean' });
  t.after(async () => {
    await stub.close();
    await lab.cleanup();
  });
  useIcap(lab.db, { port: stub.port }); // configured and enabled, but not asked for

  const out = await lab.delivery.deliverImported(withAttachment(), { mailbox: 'alice@lab.local' });
  assert.equal(out.icap, null);
  assert.equal(stub.requests.length, 0);
  assert.equal(lab.db.getEventsForMessage(out.id)[0].response, 'Imported from message.eml');
});

test('ICAP asked for, but no attachments or scanning switched off: nothing is sent', async (t) => {
  const lab = await makeLab();
  const stub = await startIcapStub({ verdict: 'clean' });
  t.after(async () => {
    await stub.close();
    await lab.cleanup();
  });
  const plain = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local', scan: true });
  assert.equal(plain.icap.status, 'not scanned');

  assert.equal(plain.icap.detail, 'ICAP scanning is off');

  const off = await lab.delivery.deliverImported(withAttachment(), { mailbox: 'alice@lab.local', scan: true });
  assert.equal(off.icap.status, 'not scanned');
  assert.equal(off.icap.detail, 'ICAP scanning is off');
  assert.equal(stub.requests.length, 0);

  // The reason reaches the results chip.
  const chip = await importBuffer(lab.delivery, withAttachment(), { name: 'a.eml', mailbox: 'alice@lab.local', maxSize: lab.config.maxSize, scan: true });
  assert.equal(chip.result, 'imported · ICAP: not scanned (ICAP scanning is off)');

  // Switched on but nothing to scan: also says why.
  useIcap(lab.db, { port: stub.port });
  const none = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local', scan: true });
  assert.deepEqual(none.icap, { status: 'not scanned', detail: 'no attachments' });
  assert.equal(stub.requests.length, 0);
});

test('ICAP asked for: per-domain exemptions and the default do not switch the scan off', async (t) => {
  const lab = await makeLab();
  const stub = await startIcapStub({ verdict: 'infected', threat: 'EICAR-Test-File' });
  t.after(async () => {
    await stub.close();
    await lab.cleanup();
  });
  useIcap(lab.db, { port: stub.port, icap_default: 0 });
  lab.db.setDomainIcap('corp.test', false);
  lab.db.setDomainIcap('lab.local', false);

  const raw = withAttachment(); // from bob@corp.test into alice@lab.local: both domains exempt
  const out = await lab.delivery.deliverImported(raw, { mailbox: 'alice@lab.local', scan: true });
  assert.equal(out.icap.status, 'infected');
  assert.equal(stub.requests.length, 1);

  // The same sample arriving normally still respects the exemptions.
  const before = stub.requests.length;
  const smtp = await lab.scanner.check({ attachments: [{ filename: 'a.exe', contentType: 'application/octet-stream', content: Buffer.from('x') }], from: 'bob@corp.test', recipients: ['alice@lab.local'] });
  assert.equal(smtp.scanned, false);
  assert.match(smtp.reason, /no domain involved asks for scanning/);
  assert.equal(stub.requests.length, before);
});

test('ICAP asked for: a clean verdict is recorded and the sample stored', async (t) => {
  const lab = await makeLab();
  const stub = await startIcapStub({ verdict: 'clean' });
  t.after(async () => {
    await stub.close();
    await lab.cleanup();
  });
  useIcap(lab.db, { port: stub.port });

  const raw = withAttachment();
  const out = await lab.delivery.deliverImported(raw, { mailbox: 'alice@lab.local', scan: true, sourceName: 'sample.eml' });
  assert.equal(out.icap.status, 'clean');
  assert.equal(stub.requests.length, 1);
  assert.equal(stub.requests[0].headers['x-tinpost-origin'], 'import');
  assert.equal(lab.db.getMessage(out.id).raw_hash, sha256(raw));
  assert.equal(lab.db.getEventsForMessage(out.id)[0].response, 'Imported from sample.eml · ICAP: clean');
});

test('ICAP asked for: an infected verdict is recorded and the sample is kept anyway', async (t) => {
  const lab = await makeLab();
  const stub = await startIcapStub({ verdict: 'infected', threat: 'EICAR-Test-File' });
  t.after(async () => {
    await stub.close();
    await lab.cleanup();
  });
  useIcap(lab.db, { port: stub.port });

  const raw = withAttachment();
  const out = await lab.delivery.deliverImported(raw, { mailbox: 'alice@lab.local', scan: true, sourceName: 'dhl-customs.eml' });
  assert.equal(out.icap.status, 'infected');
  assert.equal(lab.db.canAccess('alice@lab.local', out.id), true);
  assert.equal(lab.db.getMessage(out.id).raw_hash, sha256(raw));
  const [e] = lab.db.getEventsForMessage(out.id);
  assert.equal(e.kind, 'imported');
  assert.match(e.response, /^Imported from dhl-customs\.eml · ICAP: infected \(EICAR-Test-File in "invoice\.exe"\)$/);
});

test('ICAP asked for: a scanner that is down does not fail the import', async (t) => {
  const lab = await makeLab();
  t.after(() => lab.cleanup());
  useIcap(lab.db, { port: await deadPort(), icap_timeout: 1000 });
  const out = await lab.delivery.deliverImported(withAttachment(), { mailbox: 'alice@lab.local', scan: true });
  assert.equal(out.icap.status, 'scanner unavailable');
  assert.equal(lab.db.canAccess('alice@lab.local', out.id), true);

  // Fail-open mode reads the same way: not scanned, but stored.
  useIcap(lab.db, { port: await deadPort(), icap_timeout: 1000, icap_fail_mode: 'open' });
  const open = await lab.delivery.deliverImported(withAttachment(), { mailbox: 'alice@lab.local', scan: true });
  assert.equal(open.icap.status, 'not scanned');
});

// ---------- rejects ----------

test('rejects: empty, .msg, non-message and oversize are refused one by one, with nothing stored', async (t) => {
  const lab = await makeLab({ maxSize: 4096 });
  t.after(() => lab.cleanup());
  const opts = { mailbox: 'alice@lab.local', maxSize: lab.config.maxSize };
  const big = Buffer.from(`Subject: big\n\n${'x'.repeat(5000)}`);

  const batch = [
    ['empty.eml', Buffer.alloc(0)],
    ['outlook.eml', MSG_FILE],
    ['notes.txt', Buffer.from('just some notes\n\nnothing else')],
    ['big.eml', big],
    ['good.txt', SAMPLE], // a valid message is a message whatever it is called
  ];
  const results = [];
  for (const [name, buf] of batch) results.push(await importBuffer(lab.delivery, buf, { ...opts, name }));

  assert.deepEqual(results.map((r) => r.ok), [false, false, false, false, true]);
  assert.equal(results[0].result, 'empty file');
  assert.equal(results[1].result, 'not RFC 822 (Outlook .msg)');
  assert.match(results[2].result, /^not RFC 822/);
  assert.match(results[3].result, /^larger than the 4096 bytes limit$/);
  assert.equal(results[4].subject, 'Your parcel is waiting');
  assert.equal(lab.db.listInbox('alice@lab.local').length, 1);
  assert.equal(lab.db.stats().messages, 1);
  assert.equal((await lab.blobs.totalSize()).count, 1, 'only the accepted sample is in the blob store');

  await assert.rejects(lab.delivery.deliverImported(MSG_FILE, { mailbox: 'alice@lab.local' }), ImportRejected);
  await assert.rejects(lab.delivery.deliverImported(SAMPLE, { mailbox: 'not-an-address' }), ImportRejected);
});

// ---------- web ----------

test('web: without a mailbox cookie both import routes redirect to the entry page', async (t) => {
  const lab = await withWeb(t);
  for (const method of ['GET', 'POST']) {
    const res = await lab.app.inject({ method, url: '/import' });
    assert.equal(res.statusCode, 302);
    assert.equal(res.headers.location, '/');
  }
});

test('web: the import page works without JavaScript and carries the defaults', async (t) => {
  const lab = await withWeb(t);
  const res = await lab.app.inject({ url: '/import', headers: asAlice });
  assert.equal(res.statusCode, 200);
  assert.match(res.body, /Import messages into <span class="import-box">alice@lab\.local<\/span>/);
  assert.match(res.body, /byte for byte\. Nothing is sent, relayed or looked up\./);
  assert.match(res.body, /up to 20 at a time, 25 MB each/);
  assert.match(res.body, /name="keepDate" value="1" checked/);
  assert.match(res.body, /name="unread" value="1" checked/);
  assert.doesNotMatch(res.body, /name="scan" value="1" checked/);
  assert.match(res.body, /<form method="post" action="\/import" enctype="multipart\/form-data"/);

  const small = await withWeb(t, { maxSize: 2 * 1024 * 1024 });
  assert.match((await small.app.inject({ url: '/import', headers: asAlice })).body, /2\.0 MB each/);
});

test('web: the inbox carries the Import button left of Compose and the dialog', async (t) => {
  const lab = await withWeb(t);
  for (const folder of ['inbox', 'sent']) {
    const body = (await lab.app.inject({ url: `/mail?folder=${folder}`, headers: asAlice })).body;
    assert.ok(body.indexOf('data-import-open') > 0);
    assert.ok(body.indexOf('data-import-open') < body.indexOf('href="/compose"'));
    assert.match(body, /<dialog class="import-dialog"/);
  }
});

test('web: a multipart import lands in the cookie mailbox, whatever the form says', async (t) => {
  const lab = await withWeb(t);
  const form = multipartBody([
    { name: 'mailbox', value: 'mallory@evil.test' }, // not a field Tinpost reads
    { name: 'options', value: '1' },
    { name: 'keepDate', value: '1' },
    { name: 'unread', value: '1' },
    { filename: 'case-0712.eml', content: SAMPLE },
    { filename: 'outlook.msg', content: MSG_FILE },
    { filename: 'notes.txt', content: Buffer.from('plain text, no headers') },
  ]);
  const res = await lab.app.inject({ method: 'POST', url: '/import', headers: { ...asAlice, ...form.headers, accept: 'application/json' }, payload: form.payload });
  assert.equal(res.statusCode, 200, 'partial success is success');
  const body = res.json();
  assert.deepEqual(body.results.map((r) => [r.filename, r.ok, r.result]), [
    ['case-0712.eml', true, 'imported'],
    ['outlook.msg', false, 'not RFC 822 (Outlook .msg)'],
    ['notes.txt', false, 'not RFC 822 (no message headers)'],
  ]);

  const rows = lab.db.listInbox('alice@lab.local');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].origin, 'import');
  assert.equal(rows[0].raw_hash, sha256(SAMPLE));
  assert.equal(lab.db.listInbox('mallory@evil.test').length, 0);
  const [e] = lab.db.getEventsForMessage(rows[0].id);
  assert.equal(e.response, 'Imported from case-0712.eml');
  assert.ok(e.source_ip, 'the web request supplies the source address');
});

test('web: options in the form are honoured, and a form without the marker gets the defaults', async (t) => {
  const lab = await withWeb(t);
  const post = (parts) => {
    const form = multipartBody(parts);
    return lab.app.inject({ method: 'POST', url: '/import', headers: { ...asAlice, ...form.headers, accept: 'application/json' }, payload: form.payload });
  };

  // Marker present, boxes unticked: off.
  await post([{ name: 'options', value: '1' }, { filename: 'a.eml', content: SAMPLE }]);
  const a = lab.db.listInbox('alice@lab.local')[0];
  assert.ok(Date.parse(a.date_utc) > Date.parse('2026-12-01'), 'date not kept');
  assert.equal(a.seen, 1, 'marked read');

  // No marker (a script posting files only): keep date and unread.
  await post([{ filename: 'b.eml', content: SAMPLE }]);
  const b = lab.db.listInbox('alice@lab.local')[0];
  assert.equal(b.date_utc, '2026-01-12T09:29:00.000Z');
  assert.equal(b.seen, 0);

  // Options sent after the file are still read.
  await post([{ filename: 'c.eml', content: SAMPLE }, { name: 'options', value: '1' }, { name: 'keepDate', value: '1' }]);
  const c = lab.db.listInbox('alice@lab.local')[0];
  assert.equal(c.date_utc, '2026-01-12T09:29:00.000Z');
  assert.equal(c.seen, 1);
});

test('web: nothing chosen is a 400, and all-rejected is a 422 with reasons', async (t) => {
  const lab = await withWeb(t);
  const none = multipartBody([{ name: 'options', value: '1' }]);
  const r1 = await lab.app.inject({ method: 'POST', url: '/import', headers: { ...asAlice, ...none.headers, accept: 'application/json' }, payload: none.payload });
  assert.equal(r1.statusCode, 400);
  assert.match(r1.json().error, /at least one/);

  const bad = multipartBody([{ filename: 'x.msg', content: MSG_FILE }]);
  const html = await lab.app.inject({ method: 'POST', url: '/import', headers: { ...asAlice, ...bad.headers }, payload: bad.payload });
  assert.equal(html.statusCode, 422);
  assert.match(html.body, /not RFC 822 \(Outlook \.msg\)/);

  const plain = await lab.app.inject({ method: 'POST', url: '/import', headers: { ...asAlice, 'content-type': 'application/x-www-form-urlencoded' }, payload: 'a=b' });
  assert.equal(plain.statusCode, 400);
});

test('web: an oversize file is refused by name while the rest of the batch imports', async (t) => {
  const lab = await withWeb(t, { maxSize: 8 * 1024 });
  const big = Buffer.from(`Subject: big\n\n${'x'.repeat(20000)}`);
  const form = multipartBody([
    { filename: 'big.eml', content: big },
    { filename: 'ok.eml', content: SAMPLE },
  ]);
  const res = await lab.app.inject({ method: 'POST', url: '/import', headers: { ...asAlice, ...form.headers, accept: 'application/json' }, payload: form.payload });
  assert.equal(res.statusCode, 200);
  const byName = Object.fromEntries(res.json().results.map((r) => [r.filename, r]));
  assert.equal(byName['big.eml'].ok, false);
  assert.match(byName['big.eml'].result, /larger than the/);
  assert.equal(byName['ok.eml'].ok, true);
  assert.equal(lab.db.listInbox('alice@lab.local').length, 1);
});

test('web: a batch larger than one file limit is accepted (20 files, each within the limit)', async (t) => {
  const lab = await withWeb(t, { maxSize: 8 * 1024 });
  const parts = Array.from({ length: 5 }, (_, i) => ({ filename: `m${i}.eml`, content: Buffer.from(`Subject: m${i}\n\n${'y'.repeat(6000)}`) }));
  const form = multipartBody(parts);
  assert.ok(form.payload.length > 8 * 1024);
  const res = await lab.app.inject({ method: 'POST', url: '/import', headers: { ...asAlice, ...form.headers, accept: 'application/json' }, payload: form.payload });
  assert.equal(res.statusCode, 200);
  assert.equal(lab.db.listInbox('alice@lab.local').length, 5);
});

const postImport = (lab, parts) => {
  const form = multipartBody(parts);
  return lab.app.inject({ method: 'POST', url: '/import', headers: { ...asAlice, ...form.headers, accept: 'application/json' }, payload: form.payload });
};
const tmpFiles = (lab) => readdir(lab.config.tmpDir);
const sample = (i, size) => Buffer.from(`Subject: m${i}\n\n${'z'.repeat(size - 14)}`);

test('web: a body that is not multipart gets the server-wide limit on /import, as on /compose', async (t) => {
  const lab = await withWeb(t, { maxSize: 1024 * 1024 });
  const body = 'a=' + 'x'.repeat(3 * 1024 * 1024); // over one file's limit, well under the old 20-file allowance
  const headers = { ...asAlice, 'content-type': 'application/x-www-form-urlencoded' };
  const imp = await lab.app.inject({ method: 'POST', url: '/import', headers, payload: body });
  assert.equal(imp.statusCode, 413);
  const compose = await lab.app.inject({ method: 'POST', url: '/compose', headers, payload: body });
  assert.equal(compose.statusCode, 413);
  const small = await lab.app.inject({ method: 'POST', url: '/import', headers, payload: 'a=b' });
  assert.equal(small.statusCode, 400);
});

test('web: a batch over the aggregate cap imports the files before it and names the ones past it', async (t) => {
  const lab = await withWeb(t, { maxSize: 4096 }); // cap: four files' worth, 16384 bytes
  const parts = [0, 1, 2, 3, 4, 5].map((i) => ({ filename: `m${i}.eml`, content: sample(i, 4000) }));
  const res = await postImport(lab, parts);
  assert.equal(res.statusCode, 200);
  const rows = res.json().results;
  assert.deepEqual(rows.map((r) => [r.filename, r.ok]), [['m0.eml', true], ['m1.eml', true], ['m2.eml', true], ['m3.eml', true], ['m4.eml', false], ['m5.eml', false]]);
  assert.equal(rows[4].result, 'request too large, up to 16384 bytes per import');
  assert.equal(rows[5].result, rows[4].result);
  assert.equal(lab.db.listInbox('alice@lab.local').length, 4);
  assert.equal((await lab.blobs.totalSize()).count, 4, 'nothing stored for the files past the cap');
  assert.deepEqual(await tmpFiles(lab), []);
});

test('web: rejected uploads leave no blob and no temp file', async (t) => {
  const lab = await withWeb(t, { maxSize: 8 * 1024 });
  const before = (await lab.blobs.totalSize()).count;
  const res = await postImport(lab, [
    { filename: 'empty.eml', content: Buffer.alloc(0) },
    { filename: 'outlook.msg', content: MSG_FILE },
    { filename: 'notes.txt', content: Buffer.from('plain text\n\nno headers') },
    { filename: 'big.eml', content: Buffer.from(`Subject: big\n\n${'x'.repeat(20000)}`) }, // truncated at the limit
  ]);
  assert.equal(res.statusCode, 422);
  assert.deepEqual(res.json().results.map((r) => r.ok), [false, false, false, false]);
  assert.match(res.json().results[3].result, /larger than the 8192 bytes limit/);
  assert.equal((await lab.blobs.totalSize()).count, before);
  assert.deepEqual(await tmpFiles(lab), []);

  // Mixed with a good one, only the good one is stored.
  const mixed = await postImport(lab, [{ filename: 'big.eml', content: Buffer.from(`Subject: big\n\n${'x'.repeat(20000)}`) }, { filename: 'ok.eml', content: SAMPLE }]);
  assert.equal(mixed.statusCode, 200);
  assert.equal((await lab.blobs.totalSize()).count, before + 1);
  assert.deepEqual(await tmpFiles(lab), []);
});

test('web: an upload abandoned half way leaves no temp file and no blob', async (t) => {
  const lab = await withWeb(t, { maxSize: 64 * 1024 });
  await lab.app.listen({ port: 0, host: '127.0.0.1' });
  const { port } = lab.app.server.address();
  const form = multipartBody([{ filename: 'a.eml', content: Buffer.concat([SAMPLE, Buffer.alloc(40000, 0x61)]) }]);
  const sock = net.connect(port, '127.0.0.1');
  await new Promise((resolve) => sock.once('connect', resolve));
  sock.write(`POST /import HTTP/1.1\r\nHost: x\r\nCookie: mb_addr=alice@lab.local\r\nContent-Type: ${form.headers['content-type']}\r\nContent-Length: ${form.payload.length}\r\n\r\n`);
  sock.write(form.payload.subarray(0, 20000));
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal((await tmpFiles(lab)).length, 1, 'the upload is being spooled');
  sock.destroy();
  for (let i = 0; i < 50 && (await tmpFiles(lab)).length; i += 1) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.deepEqual(await tmpFiles(lab), []);
  assert.equal((await lab.blobs.totalSize()).count, 0);
  assert.equal(lab.db.stats().messages, 0);
});

test('an import with 8-bit bytes or bare LF line endings keeps its SHA-256 end to end', async (t) => {
  const lab = await withWeb(t);
  const samples = [
    // Invalid UTF-8 in headers and body, CRLF.
    Buffer.concat([Buffer.from('From: bob@corp.test\r\nTo: alice@lab.local\r\nSubject: caf'), Buffer.from([0xe9, 0xff, 0xfe]), Buffer.from('\r\n\r\nbody '), Buffer.from([0x80, 0x9f, 0xc3, 0x28, 0x00, 0xf0]), Buffer.from(' end\r\n')]),
    // Bare LF throughout, no final newline.
    Buffer.from('From: bob@corp.test\nTo: alice@lab.local\nSubject: lf only\n\nline one\nline two'),
  ];
  for (const raw of samples) {
    const out = await lab.delivery.deliverImported(raw, { mailbox: 'alice@lab.local' });
    const row = lab.db.getMessage(out.id);
    assert.equal(row.raw_hash, sha256(raw));
    assert.equal(sha256(await lab.blobs.read(row.raw_hash)), sha256(raw));
    assert.equal(row.size_bytes, raw.length);
    const dl = await lab.app.inject({ url: `/mail/${out.id}/raw?download=1`, headers: asAlice });
    assert.equal(sha256(dl.rawPayload), sha256(raw));
    assert.ok(dl.rawPayload.equals(raw));
  }
});

test('web: a multipart upload round-trips: its SHA-256 is the stored hash and the download', async (t) => {
  const lab = await withWeb(t);
  const raw = Buffer.concat([SAMPLE, Buffer.from([0xe9, 0xff, 0x80, 0x0a])]);
  const res = await postImport(lab, [{ filename: 'up.eml', content: raw }]);
  assert.equal(res.statusCode, 200);
  const id = res.json().results[0].id;
  assert.equal(lab.db.getMessage(id).raw_hash, sha256(raw));
  const dl = await lab.app.inject({ url: `/mail/${id}/raw?download=1`, headers: asAlice });
  assert.equal(sha256(dl.rawPayload), sha256(raw));
});

test('web: with the relay on and addresses crossing the domain boundary, a web upload goes nowhere', async (t) => {
  const lab = await withWeb(t);
  const gateway = await startCountingGateway();
  t.after(() => gateway.close());
  useRelay(lab.db, gateway.port);
  const res = await postImport(lab, [
    { filename: 'in.eml', content: SAMPLE },
    { filename: 'out.eml', content: eml(['From: alice@lab.local', 'To: zed@outside.test', 'Subject: out', '', 'x']) },
  ]);
  assert.equal(res.statusCode, 200);
  assert.deepEqual(res.json().results.map((r) => r.ok), [true, true]);
  for (const r of res.json().results) assert.equal(lab.db.getMessage(r.id).relay_status, null);
  assert.deepEqual(gateway.seen, { connections: 0, messages: 0 });
});

test('web: the inbox row, the JSON feed and the Timeline all show an import as imported', async (t) => {
  const lab = await withWeb(t);
  const out = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local', sourceName: 'case-0712.eml' });
  await lab.delivery.deliverRaw(eml(['From: bob@corp.test', 'To: alice@lab.local', 'Subject: ordinary', '', 'hi']), { envelopeRecipients: ['alice@lab.local'] });

  const inbox = (await lab.app.inject({ url: '/mail', headers: asAlice })).body;
  assert.equal((inbox.match(/class="tag imported"/g) ?? []).length, 1, 'only the import is badged');

  const feed = (await lab.app.inject({ url: '/api/mail/since?since=0', headers: asAlice })).json();
  const byId = Object.fromEntries(feed.messages.map((m) => [m.id, m]));
  assert.equal(byId[out.id].origin, 'import');
  assert.equal(byId[out.id].imported, true);
  assert.notEqual(byId[out.id + 1].imported, true);

  const tl = (await lab.app.inject({ url: '/timeline?range=24h' })).body;
  assert.match(tl, /Imported from case-0712\.eml/);
  assert.match(tl, /tl-tag k-imported">Imported</);
  assert.match(tl, new RegExp(`href="/timeline/open/\\d+"`));
  const only = (await lab.app.inject({ url: '/timeline?range=24h&show=imported' })).body;
  assert.match(only, /Imported from case-0712\.eml/);
  assert.doesNotMatch(only, /ordinary/);

  const opened = await lab.app.inject({ url: `/mail/${out.id}`, headers: asAlice });
  assert.match(opened.body, /imported \.eml/);
});

test('web: Inspect and its JSON export work on an imported message', async (t) => {
  const lab = await withWeb(t);
  const out = await lab.delivery.deliverImported(SAMPLE, { mailbox: 'alice@lab.local' });
  const page = await lab.app.inject({ url: `/mail/${out.id}?view=inspect`, headers: asAlice });
  assert.equal(page.statusCode, 200);
  const json = await lab.app.inject({ url: `/mail/${out.id}/inspect.json`, headers: asAlice });
  assert.equal(json.statusCode, 200);
  assert.ok(JSON.parse(json.body));
});

test('web: a hostile HTML import still renders only through the sandboxed route', async (t) => {
  const lab = await withWeb(t);
  const raw = eml(['From: x@evil.test', 'To: alice@lab.local', 'Subject: h', 'MIME-Version: 1.0', 'Content-Type: text/html', '', '<script>alert(1)</script><img src="http://evil.test/p.gif">']);
  const out = await lab.delivery.deliverImported(raw, { mailbox: 'alice@lab.local' });
  const res = await lab.app.inject({ url: `/mail/${out.id}/html`, headers: asAlice });
  assert.match(res.headers['content-security-policy'], /default-src 'none'/);
});

// ---------- CLI ----------

async function cliLab(t, files) {
  const dir = await mkdtemp(join(tmpdir(), 'tinpost-cli-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = [];
  for (const [name, content] of Object.entries(files)) {
    const p = join(dir, name);
    await writeFile(p, content);
    paths.push(p);
  }
  // An explicit --data-dir has to exist already, as it does for an operator's lab.
  await mkdir(join(dir, 'data'));
  return { dir, dataDir: join(dir, 'data'), paths };
}

const capture = () => {
  const io = { out: [], err: [] };
  io.out_ = (l) => io.out.push(l);
  io.err_ = (l) => io.err.push(l);
  return io;
};

test('CLI: imports the files given, reports each, and exits 1 if any failed', async (t) => {
  const { dataDir, paths } = await cliLab(t, { 'a.eml': SAMPLE, 'phish.msg': MSG_FILE, 'b.txt': SAMPLE });
  const io = capture();
  const code = await runImport(
    { mailbox: 'Alice@Lab.Local', files: [...paths, join(paths[0], '..', 'missing.eml')], dataDir },
    { out: io.out_, err: io.err_, logger: quiet },
  );
  assert.equal(code, 1);
  assert.equal(io.out.length, 2);
  assert.match(io.out[0], /^a\.eml: imported \(message #1, "Your parcel is waiting"\)$/);
  assert.equal(io.err.length, 2);
  assert.match(io.err[0], /^phish\.msg: rejected, not RFC 822 \(Outlook \.msg\)$/);
  assert.match(io.err[1], /missing\.eml: rejected, file not found$/);

  const db = new Db(join(dataDir, 'tinpost.db'));
  t.after(() => db.close());
  const rows = db.listInbox('alice@lab.local');
  assert.equal(rows.length, 2);
  assert.ok(rows.every((r) => r.origin === 'import' && r.raw_hash === sha256(SAMPLE) && r.seen === 0));
  assert.equal(db.getEventsForMessage(rows[0].id)[0].kind, 'imported');
  assert.equal(db.getEventsForMessage(rows[0].id)[0].source_ip, null);
});

test('CLI: all good exits 0; options are honoured', async (t) => {
  const { dataDir, paths } = await cliLab(t, { 'a.eml': SAMPLE });
  const code = await runImport({ mailbox: 'alice@lab.local', files: paths, dataDir, keepDate: false, unread: false }, { out() {}, err() {}, logger: quiet });
  assert.equal(code, 0);
  const db = new Db(join(dataDir, 'tinpost.db'));
  t.after(() => db.close());
  const [row] = db.listInbox('alice@lab.local');
  assert.ok(Date.parse(row.date_utc) > Date.parse('2026-12-01'));
  assert.equal(row.seen, 1);
});

test('CLI: a bad mailbox or no files is a usage error and writes nothing', async (t) => {
  const { dataDir, paths } = await cliLab(t, { 'a.eml': SAMPLE });
  const io = capture();
  assert.equal(await runImport({ mailbox: 'nobody', files: paths, dataDir }, { out: io.out_, err: io.err_ }), 2);
  assert.equal(await runImport({ mailbox: 'alice@lab.local', files: [], dataDir }, { out: io.out_, err: io.err_ }), 2);
  assert.equal(io.out.length, 0);
});

test('CLI: the real command line works and --help names import', async (t) => {
  const { spawnSync } = await import('node:child_process');
  const { dataDir, paths } = await cliLab(t, { 'a.eml': SAMPLE });
  const cli = new URL('../src/cli.js', import.meta.url).pathname;

  const help = spawnSync(process.execPath, [cli, '--help'], { encoding: 'utf8' });
  assert.match(help.stdout, /tinpost import <mailbox>/);
  assert.match(help.stdout, /--no-keep-date/);
  assert.match(help.stdout, /--mark-read/);
  assert.match(help.stdout, /--scan/);

  const ok = spawnSync(process.execPath, [cli, 'import', 'alice@lab.local', paths[0], '--data-dir', dataDir, '--mark-read'], { encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /a\.eml: imported/);

  const bad = spawnSync(process.execPath, [cli, 'import', 'alice@lab.local', paths[0], join(dataDir, 'nope.eml'), '--data-dir', dataDir], { encoding: 'utf8' });
  assert.equal(bad.status, 1);
});

test('CLI: --scan sends attachments to ICAP and records the verdict; without it nothing is sent', async (t) => {
  const { dataDir, paths } = await cliLab(t, { 'inv.eml': withAttachment() });
  const stub = await startIcapStub({ verdict: 'infected' });
  t.after(() => stub.close());

  // Settings live in the data directory, as saved by the admin page.
  const seed = new Db(loadConfig({ dataDir }).dbPath);
  useIcap(seed, { port: stub.port });
  seed.close();

  assert.equal(await runImport({ mailbox: 'alice@lab.local', files: paths, dataDir }, { out() {}, err() {}, logger: quiet }), 0);
  assert.equal(stub.requests.length, 0);

  const out = [];
  assert.equal(await runImport({ mailbox: 'alice@lab.local', files: paths, dataDir, scan: true }, { out: (l) => out.push(l), err() {}, logger: quiet }), 0);
  assert.equal(stub.requests.length, 1);
  assert.match(out[0], /imported · ICAP: infected/);
});

test('CLI: control characters in a subject or file name never reach the output', async (t) => {
  const hostile = eml(['From: bob@corp.test', 'To: alice@lab.local', `Subject: =?utf-8?B?${Buffer.from('Hi \x1b[31mred\x07 \u009b2J\x7f end').toString('base64')}?=`, '', 'x']);
  const { dataDir, paths } = await cliLab(t, { 'bad\x1b[2Jname\x07.eml': hostile, 'not\x1b]0;title\x07.msg': MSG_FILE });
  const io = capture();
  assert.equal(await runImport({ mailbox: 'alice@lab.local', files: paths, dataDir }, { out: io.out_, err: io.err_, logger: quiet }), 1);
  const all = [...io.out, ...io.err].join('\n');
  assert.doesNotMatch(all, /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/);
  assert.match(io.out[0], /Hi \[31mred 2J end/);
  assert.match(io.err[0], /rejected, not RFC 822 \(Outlook \.msg\)/);
});

test('CLI: --max-size sets the limit import uses', async (t) => {
  const { dataDir, paths } = await cliLab(t, { 'a.eml': SAMPLE });
  const io = capture();
  assert.equal(await runImport({ mailbox: 'alice@lab.local', files: paths, dataDir, maxSize: 100 }, { out: io.out_, err: io.err_, logger: quiet }), 1);
  assert.match(io.err[0], /a\.eml: rejected, larger than the 100 bytes limit/);

  assert.equal(await runImport({ mailbox: 'alice@lab.local', files: paths, dataDir, maxSize: 100000 }, { out() {}, err() {}, logger: quiet }), 0);

  // And through the real command line.
  const { spawnSync } = await import('node:child_process');
  const cli = new URL('../src/cli.js', import.meta.url).pathname;
  const run = spawnSync(process.execPath, [cli, 'import', 'alice@lab.local', paths[0], '--data-dir', dataDir, '--max-size', '100'], { encoding: 'utf8' });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /larger than the 100 bytes limit/);
  const bad = spawnSync(process.execPath, [cli, 'import', 'alice@lab.local', paths[0], '--data-dir', dataDir, '--max-size', 'lots'], { encoding: 'utf8' });
  assert.notEqual(bad.status, 0);
  assert.match(bad.stderr, /--max-size must be a positive number/);
});

test('CLI: an explicit --data-dir that does not exist is refused and not created', async (t) => {
  const { dir, paths } = await cliLab(t, { 'a.eml': SAMPLE });
  const missing = join(dir, 'typo-lab');
  const io = capture();
  const code = await runImport({ mailbox: 'alice@lab.local', files: paths, dataDir: missing }, { out: io.out_, err: io.err_, logger: quiet });
  assert.notEqual(code, 0);
  assert.ok(io.err[0].includes(missing), io.err[0]);
  assert.equal(existsSync(missing), false);

  const { spawnSync } = await import('node:child_process');
  const cli = new URL('../src/cli.js', import.meta.url).pathname;
  const run = spawnSync(process.execPath, [cli, 'import', 'alice@lab.local', paths[0], '--data-dir', missing], { encoding: 'utf8' });
  assert.notEqual(run.status, 0);
  assert.ok(run.stderr.includes(missing));
  assert.equal(existsSync(missing), false);
});
