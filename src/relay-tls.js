import tls from 'node:tls';
import SMTPConnection from 'nodemailer/lib/smtp-connection';
import { cleanText, describePeerCertificate, pinApplies, writePin } from './tlsinfo.js';

/**
 * The relay client when STARTTLS to the gateway is not Off.
 *
 * Off keeps nodemailer's ordinary transport (see relay.js). When TLS is in play the
 * client has to look at the gateway's certificate after the upgrade and before it
 * sends the password or a single MAIL FROM, which the transport has no hook for. So
 * this drives nodemailer's own SMTPConnection one step at a time:
 *
 *   connect (EHLO, STARTTLS, upgrade, EHLO again) -> look at TLS -> check the
 *   certificate -> log in -> send -> QUIT
 *
 * A failed check destroys the connection on the spot. Nothing after it runs.
 */

/**
 * The one place the private `connection._socket` is read. It is the TLS socket only
 * once the connection has been upgraded; anything else means nodemailer changed and
 * this client must be looked at again, so say so loudly instead of guessing.
 */
export function tlsSocketOf(connection) {
  const socket = connection._socket;
  if (!(socket instanceof tls.TLSSocket)) {
    throw new Error('nodemailer no longer exposes the upgraded TLS socket as connection._socket; the relay client needs updating');
  }
  return socket;
}

/**
 * Whether the gateway's EHLO reply advertised STARTTLS. The one place the private
 * `connection._ehloLines` (the capability lines of the last 2xx EHLO) is read. Unlike
 * the error that ends a failed upgrade, which can arrive as a dropped connection with
 * no TLS code at all, this does not depend on how the failure surfaced. Before any EHLO
 * reply there is nothing advertised, so it is false.
 */
export function starttlsAdvertised(connection) {
  const lines = connection._ehloLines;
  return Array.isArray(lines) && lines.some((line) => /^STARTTLS\b/i.test(String(line)));
}

/** Everything the TLS socket can tell us once the upgrade is done. */
function factsFromSocket(socket) {
  const cert = socket.getPeerCertificate(true);
  if (!cert || !cert.raw) throw new Error('the gateway did not present a certificate');
  return {
    offered: true,
    used: true,
    protocol: socket.getProtocol(),
    cipher: socket.getCipher()?.standardName || socket.getCipher()?.name,
    cert: describePeerCertificate(cert),
  };
}

/** Run one callback-style connection step, failing on the connection's own errors too. */
function step(connection, start) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      connection.removeListener('error', onError);
      connection.removeListener('end', onEnd);
      fn(value);
    };
    const onError = (err) => finish(reject, err);
    const onEnd = () => finish(reject, new Error('Connection closed unexpectedly'));
    connection.once('error', onError);
    connection.once('end', onEnd);
    start((err, value) => (err ? finish(reject, err) : finish(resolve, value)));
  });
}

/** The connection never throws an uncaught 'error', whatever happens after a step. */
function newConnection(config) {
  const connection = new SMTPConnection({
    host: config.host,
    port: config.port,
    secure: false,
    name: config.name,
    // STARTTLS is taken whenever the gateway offers it; whether it must be offered is
    // decided here afterwards, so "not offered" can be told apart from "failed".
    ignoreTLS: false,
    requireTLS: false,
    connectionTimeout: config.timeout,
    greetingTimeout: config.timeout,
    socketTimeout: config.timeout,
    tls: {
      minVersion: 'TLSv1.2',
      // Full check is Node's own verification, during the handshake. Off and pin
      // look at the certificate afterwards, so the handshake itself accepts it.
      rejectUnauthorized: config.verify === 'full',
      // Test-only: a CA the tests trust without touching the machine's trust store.
      // relayConfig never sets this; nothing in the app does.
      ...(config.ca ? { ca: config.ca } : {}),
    },
  });
  connection.on('error', () => {});
  return connection;
}

/** The last words of an OpenSSL error, in plain terms. */
function plainReason(err) {
  let text = cleanText(err?.message || String(err)).replace(/^Error initiating TLS - /, '');
  if (/^error:[0-9A-F]+:/i.test(text)) text = text.split(':').pop();
  if (/^timeout$/i.test(text)) return 'the gateway did not finish the handshake in time';
  if (/closed unexpectedly/i.test(text)) return 'the gateway closed the connection';
  return text.trim() || 'unknown error';
}

/**
 * Node's own certificate verification failures, in plain words. Anything else that
 * goes wrong during a handshake is not a failed check and returns null.
 */
function certificateProblem(err, host) {
  const text = cleanText(err?.message || '');
  if (/^self[- ]signed certificate|^self signed certificate in certificate chain/i.test(text)) return 'the certificate is self-signed';
  if (/^unable to verify the first certificate|^unable to get (local )?issuer certificate/i.test(text)) {
    return 'the certificate is signed by a CA this machine does not trust';
  }
  if (/^Hostname\/IP does not match certificate's altnames/i.test(text)) return `the certificate is not valid for ${cleanText(host)}`;
  if (/^certificate has expired/i.test(text)) return 'the certificate has expired';
  if (/^certificate is not yet valid/i.test(text)) return 'the certificate is not valid yet';
  if (/^(certificate (has been revoked|signature failure|chain too long|rejected|untrusted)|unable to get certificate CRL|invalid CA certificate)/i.test(text)) {
    return text.replace(/;.*$/, '');
  }
  return null;
}

function pinProblem(config, cert) {
  if (!pinApplies(config.pin, config.host, config.port)) {
    return 'Pin fingerprint is on but no certificate has been pinned. Press Test connection to pin the one the gateway presents.';
  }
  if (config.pin.fingerprint === cert.fingerprint) return null;
  return `The gateway's certificate has changed. Pinned: ${config.pin.fingerprint} Presented: ${cert.fingerprint} Nothing was sent. If the change is expected, press Test connection to pin the new one.`;
}

/**
 * Connect, upgrade if the gateway offers STARTTLS, and apply every rule that has to
 * hold before a password or an envelope is sent.
 *
 * @returns {Promise<{ connection?: object, tls: object, failure?: string, plain?: boolean }>}
 *   `failure` is a finished sentence for the operator; `plain` marks an error that
 *   is not about TLS, so the caller words it the way it words any gateway error.
 */
async function openSession(config, { checkPin }) {
  const where = `${config.host}:${config.port}`;
  const connection = newConnection(config);
  const stop = (extra) => {
    connection.close();
    return extra;
  };

  try {
    await step(connection, (done) => connection.connect(() => done(null)));
  } catch (err) {
    connection.close();
    // STARTTLS advertised and no upgrade yet means
    // the failure came during the STARTTLS exchange, however it surfaced (a dropped
    // connection carries no ETLS code).
    const advertised = starttlsAdvertised(connection);
    const handshake = connection.upgrading || err.code === 'ETLS' || err.command === 'STARTTLS' || (advertised && !connection.secure);
    // What actually happened: STARTTLS was on offer, and the upgrade either completed
    // (secure) or it was tried.
    const facts = { offered: handshake || advertised || connection.secure, used: connection.secure };
    if (connection.secure) {
      try {
        Object.assign(facts, factsFromSocket(tlsSocketOf(connection)));
      } catch {
        // The facts are a courtesy here; the failure below is what matters.
      }
    }
    if (!handshake) return { tls: facts, failure: err, plain: true };
    const problem = config.verify === 'full' ? certificateProblem(err, config.host) : null;
    if (problem) {
      return { tls: facts, fullCheckProblem: problem, failure: `The gateway's certificate failed the full check: ${problem}. Nothing was sent.` };
    }
    return { tls: facts, failure: `TLS handshake with ${where} failed: ${plainReason(err)}.` };
  }

  if (!connection.secure) {
    const facts = { offered: false, used: false };
    if (config.tls === 'required') {
      return { tls: facts, failure: stop('The gateway did not offer STARTTLS and TLS is required, so nothing was sent.') };
    }
    // If offered, gateway without STARTTLS: plain SMTP, login included. The operator
    // chose that setting, and the page and the Relay log say so.
    return { connection, tls: facts };
  }

  let facts;
  try {
    facts = factsFromSocket(tlsSocketOf(connection));
  } catch (err) {
    connection.close();
    return { tls: { offered: true, used: false }, failure: `TLS handshake with ${where} failed: ${plainReason(err)}.` };
  }

  if (checkPin && config.verify === 'pin') {
    const problem = pinProblem(config, facts.cert);
    if (problem) {
      // Before AUTH and before MAIL FROM: drop the socket, do not say goodbye.
      tlsSocketOf(connection).destroy();
      connection.close();
      return { tls: facts, failure: problem };
    }
  }
  return { connection, tls: facts };
}

/** QUIT politely, but never wait longer than the relay timeout allows. */
async function finish(connection, timeout) {
  await new Promise((resolve) => {
    const timer = setTimeout(resolve, Math.min(timeout, 2000));
    connection.once('end', () => {
      clearTimeout(timer);
      resolve();
    });
    try {
      connection.quit();
    } catch {
      clearTimeout(timer);
      resolve();
    }
  });
  connection.close();
}

/**
 * Hand a message to the gateway over STARTTLS. Same shape as the plain path's result,
 * plus `tls`. Never throws.
 */
export async function relayMessageTls(config, { from, to, raw }, describeError) {
  const failed = (error, tlsFacts) => ({ ok: false, accepted: [], rejected: [...to], error, tls: tlsFacts });

  const session = await openSession(config, { checkPin: true });
  if (session.failure) {
    return failed(session.plain ? describeError(session.failure) : session.failure, session.tls);
  }
  const { connection, tls: facts } = session;

  // Every check has passed: from here the gateway is handed the login or the envelope.
  const reached = { reachedGateway: true };
  try {
    if (config.auth) {
      await step(connection, (done) => connection.login({ user: config.user, pass: config.pass }, done));
    }
    const info = await step(connection, (done) => connection.send({ from, to }, raw, done));
    const accepted = (info.accepted ?? []).map(String);
    const rejected = (info.rejected ?? []).map(String);
    const rejectedDetail = (info.rejectedErrors ?? []).map(describeError).join('; ');
    await finish(connection, config.timeout);
    return {
      ok: rejected.length === 0,
      accepted,
      rejected,
      response: info.response,
      error: rejected.length ? rejectedDetail || `The gateway refused ${rejected.join(', ')}` : undefined,
      tls: facts,
      // Only a failure needs to say whether the gateway was reached.
      ...(rejected.length ? reached : {}),
    };
  } catch (err) {
    connection.close();
    return { ...failed(describeError(err), facts), ...reached };
  }
}

/**
 * Test connection only, after a failed full check: what certificate is the gateway
 * presenting? Connects, upgrades without verifying, reads it, and QUITs. No login,
 * no mail, and the result is never trusted for anything but showing it.
 */
async function peekCertificate(config) {
  const probe = await openSession({ ...config, verify: 'off', tls: 'required', auth: false, ca: undefined }, { checkPin: false });
  if (!probe.connection) return null;
  await finish(probe.connection, config.timeout);
  // Read without verification, so it is marked for the page to say "not verified".
  return probe.tls.cert ? { ...probe.tls.cert, unverified: true } : null;
}

/**
 * Test connection over STARTTLS: connect, upgrade, check, log in, QUIT. Sends no mail.
 * In pin mode this is the only thing that writes the pin.
 */
export async function testRelayTls(db, config, describeError) {
  const where = `${config.host}:${config.port}`;
  const session = await openSession(config, { checkPin: false });
  if (session.failure) {
    let { failure: error, tls: facts } = session;
    if (session.plain) error = `Could not use ${where}: ${describeError(session.failure)}`;
    if (session.fullCheckProblem) {
      // So the operator can pin it knowingly: look at the certificate on a second,
      // check-only connection. It never logs in and never sends mail.
      const cert = await peekCertificate(config);
      if (cert) {
        facts = { ...facts, cert };
        if (/has expired/.test(session.fullCheckProblem) && cert.validTo) {
          error = `The gateway's certificate failed the full check: the certificate expired on ${cert.validTo}. Nothing was sent.`;
        }
      }
    }
    return { ok: false, where, error, tls: facts, login: 'none' };
  }
  const { connection, tls: facts } = session;

  let pin;
  let changedCert = false;
  if (config.verify === 'pin' && facts.used) {
    const previous = config.pin;
    const same = previous && previous.fingerprint === facts.cert.fingerprint && pinApplies(previous, config.host, config.port);
    // A certificate that differs from the pin for this very address is not trusted
    // with the password on the run that notices it.
    changedCert = !same && !!previous && pinApplies(previous, config.host, config.port);
    pin = { status: same ? 'unchanged' : previous ? 'updated' : 'pinned' };
    if (!same) {
      if (previous) pin.previous = previous.fingerprint;
      writePin(db, {
        fingerprint: facts.cert.fingerprint,
        host: config.host,
        port: config.port,
        subject: facts.cert.subject,
        issuer: facts.cert.issuer,
        validTo: facts.cert.validTo,
        pinnedAt: new Date().toISOString(),
      });
    }
  }

  let login = 'none';
  try {
    if (config.auth && changedCert) {
      login = 'skipped';
    } else if (config.auth) {
      await step(connection, (done) => connection.login({ user: config.user, pass: config.pass }, done));
      login = facts.used ? 'tls' : 'clear';
    }
    await finish(connection, config.timeout);
  } catch (err) {
    connection.close();
    return { ok: false, where, error: `Could not use ${where}: ${describeError(err)}`, tls: facts, login: 'none', ...(pin ? { pin } : {}) };
  }

  const how = facts.used ? ` over ${facts.protocol} (${facts.cipher})` : ', but did not offer STARTTLS, so nothing was encrypted';
  const accepted = config.auth && login !== 'skipped' ? ` and accepted the login for ${config.user}` : '';
  const skipped = login === 'skipped' ? ' The certificate changed, so the password was not sent. Press Test connection again to log in with the new pin.' : '';
  return {
    ok: true,
    where,
    detail: `${where} answered${how}${accepted}. No mail was sent.${skipped}`,
    tls: facts,
    login,
    ...(pin ? { pin } : {}),
  };
}
