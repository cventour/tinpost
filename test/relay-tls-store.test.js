import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { makeLab } from './helpers.js';
import { Db } from '../src/db.js';
import { SETTINGS, RELAY_SETTINGS, readSetting, readDisplayValue, readAllDisplay, readAllEffective, validateSetting, saveSettings } from '../src/settings.js';
import {
  readPin,
  writePin,
  pinApplies,
  formatFingerprint,
  cleanText,
  describePeerCertificate,
  tlsRecord,
  parseTlsRecord,
} from '../src/tlsinfo.js';
import { makeCerts, peerCertificateOf } from './tls-fixtures.js';

const msg = (over = {}) => ({
  messageId: '<a@x>', fromAddr: 'a@x.test', dateUtc: '2026-01-01T00:00:00Z', receivedAt: '2026-01-01T00:00:00Z', rawHash: 'h', ...over,
});

test('new TLS settings have the agreed defaults', async () => {
  const lab = await makeLab();
  try {
    assert.equal(readSetting(lab.db, 'relay_tls'), 'off');
    assert.equal(readSetting(lab.db, 'relay_tls_verify'), 'off');
    assert.equal(readSetting(lab.db, 'smtp_starttls'), false);
    assert.equal(readSetting(lab.db, 'smtp_tls_cert'), '');
    assert.equal(readSetting(lab.db, 'smtp_tls_key'), '');
    assert.equal(readDisplayValue(lab.db, 'smtp_starttls'), '0');
    assert.equal(readDisplayValue(lab.db, 'smtp_tls_cert'), '');
    assert.equal(readAllDisplay(lab.db).relay_tls, 'off');
    assert.equal(readAllEffective(lab.db).smtp_tls_key, '');
  } finally {
    await lab.cleanup?.();
  }
});

test('relay_tls and relay_tls_verify accept only their choices', () => {
  for (const v of ['off', 'opportunistic', 'required']) assert.deepEqual(validateSetting('relay_tls', v), { ok: true, value: v });
  for (const v of ['off', 'pin', 'full']) assert.deepEqual(validateSetting('relay_tls_verify', v), { ok: true, value: v });
  assert.equal(validateSetting('relay_tls', 'always').ok, false);
  assert.equal(validateSetting('relay_tls_verify', 'on').ok, false);
  assert.equal(validateSetting('smtp_starttls', '1').value, '1');
  assert.equal(validateSetting('smtp_starttls', 'maybe').ok, false);
});

test('path settings: empty or an absolute, clean path', () => {
  assert.deepEqual(validateSetting('smtp_tls_cert', ''), { ok: true, value: '' });
  assert.deepEqual(validateSetting('smtp_tls_cert', '  /etc/tinpost/a.crt '), { ok: true, value: '/etc/tinpost/a.crt' });
  assert.deepEqual(validateSetting('smtp_tls_key', '/etc/x/../tinpost//k.pem'), { ok: true, value: '/etc/tinpost/k.pem' });
  const rel = validateSetting('smtp_tls_cert', 'gateway.crt');
  assert.equal(rel.ok, false);
  assert.match(rel.error, /absolute path/);
  assert.equal(validateSetting('smtp_tls_key', '/etc/a\nb').ok, false);
  assert.equal(validateSetting('smtp_tls_key', '/etc/a\x00b').ok, false);
  assert.equal(validateSetting('smtp_tls_key', '/etc/a\x7fb').ok, false);
  assert.equal(validateSetting('smtp_tls_key', '/' + 'a'.repeat(4096)).ok, false);
});

test('saveSettings stores the new keys, and the pin is not a form setting', async () => {
  const lab = await makeLab();
  try {
    const r = saveSettings(lab.db, { relay_tls: 'required', relay_tls_verify: 'pin', smtp_starttls: '1', smtp_tls_cert: '/a/b.crt', relay_tls_pin: 'evil' });
    assert.equal(r.ok, true);
    assert.equal(readSetting(lab.db, 'relay_tls'), 'required');
    assert.equal(readSetting(lab.db, 'smtp_tls_cert'), '/a/b.crt');
    assert.equal(lab.db.getSetting('relay_tls_pin'), null);
    assert.equal('relay_tls_pin' in SETTINGS, false);
    assert.equal('relay_tls_pin' in RELAY_SETTINGS, false);
  } finally {
    await lab.cleanup?.();
  }
});

test('relay_port hint no longer claims there is no TLS', () => {
  assert.equal(
    RELAY_SETTINGS.relay_port.hint,
    'Port 25 is the usual one for server-to-server mail, with or without STARTTLS; use the port the gateway listens on.',
  );
});

test('pin round-trips and applies to host and port only', async () => {
  const lab = await makeLab();
  try {
    assert.equal(readPin(lab.db), null);
    const pin = { fingerprint: 'AA:BB', host: 'Gw.Example.Test', port: 25, subject: 'gw', issuer: 'gw', validTo: '2030-01-01', pinnedAt: '2026-12-10T00:00:00.000Z' };
    writePin(lab.db, pin);
    assert.deepEqual(readPin(lab.db), pin);
    assert.equal(pinApplies(pin, 'gw.example.test', 25), true);
    assert.equal(pinApplies(pin, 'gw.example.test', '25'), true);
    assert.equal(pinApplies(pin, 'other.test', 25), false);
    assert.equal(pinApplies(pin, 'gw.example.test', 2525), false);
    assert.equal(pinApplies(null, 'gw.example.test', 25), false);
    lab.db.setSetting('relay_tls_pin', '{not json');
    assert.equal(readPin(lab.db), null);
    lab.db.setSetting('relay_tls_pin', '"a string"');
    assert.equal(readPin(lab.db), null);
  } finally {
    await lab.cleanup?.();
  }
});

test('formatFingerprint', () => {
  assert.equal(formatFingerprint(Buffer.from([0x4f, 0x9a, 0x01])), '4F:9A:01');
  assert.equal(formatFingerprint('4f9a01'), '4F:9A:01');
  assert.equal(formatFingerprint('4f:9a:01'), '4F:9A:01');
  const full = formatFingerprint(Buffer.alloc(32, 0xab));
  assert.equal(full.length, 95);
});

test('cleanText strips C0 and C1 control characters', () => {
  assert.equal(cleanText('a\x00b\x07c\x1bd\x7fe\x85f\x9fg\r\nh'), 'abcdefgh');
  assert.equal(cleanText('plain <b> é'), 'plain <b> é');
  assert.equal(cleanText(undefined), '');
});

test('describePeerCertificate on a real certificate', async () => {
  const certs = makeCerts();
  const self = describePeerCertificate(await peerCertificateOf(certs.selfSigned));
  assert.equal(self.subject, 'localhost');
  assert.equal(self.issuer, 'localhost');
  assert.equal(self.selfSigned, true);
  assert.match(self.validTo, /^\d{4}-\d{2}-\d{2}$/);
  assert.equal(self.fingerprint.length, 95);
  assert.match(self.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

  const signed = describePeerCertificate(await peerCertificateOf(certs.leaf));
  assert.equal(signed.subject, 'localhost');
  assert.equal(signed.issuer, 'Tinpost Test CA');
  assert.equal(signed.selfSigned, false);

  const expired = describePeerCertificate(await peerCertificateOf(certs.expired));
  assert.equal(expired.validTo, '2020-01-02');

  const hostile = describePeerCertificate(await peerCertificateOf(certs.hostile));
  assert.equal(hostile.subject, '<script>alert(1)</script>evil');
  assert.equal(/[\x00-\x1f\x7f]/.test(hostile.subject), false);
});

test('describePeerCertificate falls back to the first subject field', () => {
  const raw = Buffer.from('x');
  const d = describePeerCertificate({ raw, subject: { O: 'Acme' }, issuer: { O: 'Acme' }, valid_to: 'Dec  7 09:54:05 2036 GMT' });
  assert.equal(d.subject, 'Acme');
  assert.equal(d.selfSigned, true);
  assert.equal(d.validTo, '2036-12-07');
});

test('tlsRecord and parseTlsRecord round-trip', () => {
  assert.equal(tlsRecord(null), null);
  assert.equal(tlsRecord(undefined), null);
  assert.equal(tlsRecord({ offered: true, used: false }), '{"tls":false}');
  const used = tlsRecord({ used: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384' });
  assert.equal(used, '{"tls":true,"protocol":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}');
  assert.deepEqual(parseTlsRecord(used), { tls: true, protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384' });
  assert.deepEqual(parseTlsRecord('{"tls":false}'), { tls: false });
  assert.equal(parseTlsRecord(null), null);
  assert.equal(parseTlsRecord(''), null);
  assert.equal(parseTlsRecord('nonsense'), null);
  assert.equal(parseTlsRecord('{"other":1}'), null);
});

test('messages.relay_tls is stored and read back, null by default', async () => {
  const lab = await makeLab();
  try {
    const a = lab.db.insertMessage(msg(), [{ address: 'b@y.test', kind: 'to' }], []);
    const b = lab.db.insertMessage(msg({ relayTls: '{"tls":false}' }), [{ address: 'b@y.test', kind: 'to' }], []);
    assert.equal(lab.db.getMessage(a).relay_tls, null);
    assert.equal(lab.db.getMessage(b).relay_tls, '{"tls":false}');
  } finally {
    await lab.cleanup?.();
  }
});

test('a v0.9.0 database gains relay_tls, null for old rows', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'tinpost-mig-'));
  const path = join(dir, 'old.db');
  try {
    // Make a database, then take the column away to leave exactly the v0.9.0 shape.
    const first = new Db(path);
    first.insertMessage(msg({ messageId: '<old@x>' }), [{ address: 'b@y.test', kind: 'to' }], []);
    first.close();
    const raw = new DatabaseSync(path);
    raw.exec('ALTER TABLE messages DROP COLUMN relay_tls');
    assert.equal(raw.prepare('PRAGMA table_info(messages)').all().some((c) => c.name === 'relay_tls'), false);
    raw.close();

    const db = new Db(path);
    const id = db.insertMessage(msg({ messageId: '<new@x>', relayTls: '{"tls":false}' }), [{ address: 'b@y.test', kind: 'to' }], []);
    assert.equal(db.getMessage(1).relay_tls, null);
    assert.equal(db.getMessage(id).relay_tls, '{"tls":false}');
    db.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
