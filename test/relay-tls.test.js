import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeLab } from './helpers.js';
import { makeCerts, startTlsGateway } from './tls-fixtures.js';
import { relayConfig, relayMessage, testRelay } from '../src/relay.js';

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
