import { cleanText } from '../tlsinfo.js';

/**
 * What the Test connection card says, worked out from a `testRelay` result. Every
 * string here may carry certificate text, which belongs to the gateway and is
 * untrusted: control characters are stripped, and the page escapes the rest.
 */

const clean = (s) => cleanText(String(s ?? ''));

function protocolName(protocol) {
  return clean(protocol).replace(/^TLSv(\d)\.(\d)$/, 'TLS $1.$2');
}

/** Rows for the facts a result carries; only the ones that are known. */
export function describeProbe(result, config) {
  const tls = result.tls;
  const inTlsMode = !!tls;
  const rows = [];
  const unverified = tls?.cert?.unverified ? ' (not verified)' : '';

  if (tls?.used) rows.push({ label: 'Protocol', value: `${protocolName(tls.protocol)} · ${clean(tls.cipher)}` });
  if (tls?.cert) {
    const c = tls.cert;
    const who = c.selfSigned ? 'self-signed' : `issued by ${clean(c.issuer)}`;
    const expiry = c.validTo ? `, expires ${clean(c.validTo)}` : '';
    rows.push({ label: 'Certificate', value: `${clean(c.subject)}, ${who}${expiry}${unverified}` });

    let pinNote = '';
    if (result.pin) {
      pinNote = result.pin.status === 'updated'
        ? ` (pin updated: was ${clean(result.pin.previous)} now ${clean(c.fingerprint)})`
        : ' (pinned)';
    }
    rows.push({ label: 'SHA-256', value: `${clean(c.fingerprint)}${pinNote}${unverified}`, mono: true });
  }

  if (result.ok) {
    let login;
    if (inTlsMode) {
      login = {
        tls: 'sent inside TLS',
        clear: 'sent in the clear',
        none: 'not used',
        skipped: 'not sent: the certificate changed (press Test connection again)',
      }[result.login] ?? 'not used';
    } else {
      login = config.auth ? 'sent in the clear' : 'not used';
    }
    rows.push({ label: 'Login', value: login });
  }

  let headline = null;
  if (result.ok && inTlsMode) {
    headline = `Connected to ${clean(result.where)} — ${tls.used ? 'STARTTLS offered and used' : 'STARTTLS not offered'}`;
  }
  const offNote = result.ok && !inTlsMode ? 'STARTTLS not used because STARTTLS is Off' : null;
  return { headline, offNote, rows };
}

/** The `relay:` log line for a Test connection in a TLS mode, or null in Off mode. */
export function probeLogLine(result) {
  const tls = result.tls;
  if (!tls) return null;
  const where = clean(result.where);
  const fp = tls.cert ? `, certificate SHA-256 ${clean(tls.cert.fingerprint)}` : '';
  const unverified = tls.cert?.unverified ? ' (not verified)' : '';
  if (!result.ok) return `relay: test connection to ${where} failed${fp}${unverified}`;
  if (!tls.used) return `relay: test connection to ${where}: STARTTLS not offered`;
  return `relay: test connection to ${where}: ${clean(tls.protocol)} (${clean(tls.cipher)})${fp}`;
}
