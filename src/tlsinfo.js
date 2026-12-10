import { createHash, X509Certificate } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import tls from 'node:tls';

/**
 * Small, pure helpers for TLS facts: how a certificate is described, how the pinned
 * gateway certificate is stored, and how a message's TLS record is kept in the
 * database. Nothing here opens a connection.
 *
 * Certificate text comes from the other end of a connection and is untrusted, so
 * everything shown or logged goes through `cleanText` first.
 */

const PIN_KEY = 'relay_tls_pin';

/** Remove C0 and C1 control characters (including line breaks and NUL). */
export function cleanText(s) {
  return String(s ?? '').replace(/[\x00-\x1f\x7f-\x9f]/g, '');
}

/** `4F:9A:...`: uppercase, colon-separated, from a Buffer or a hex string. */
export function formatFingerprint(bufOrHex) {
  const hex = Buffer.isBuffer(bufOrHex) ? bufOrHex.toString('hex') : String(bufOrHex).replace(/[^0-9a-fA-F]/g, '');
  return (hex.toUpperCase().match(/.{1,2}/g) ?? []).join(':');
}

function nameOf(dn) {
  if (!dn || typeof dn !== 'object') return '';
  const pick = (v) => (Array.isArray(v) ? v[0] : v);
  const cn = pick(dn.CN);
  if (cn) return cleanText(cn);
  const first = Object.values(dn)[0];
  return cleanText(pick(first));
}

/** What an operator needs to know about a certificate from `getPeerCertificate()`. */
export function describePeerCertificate(cert) {
  const same = JSON.stringify(cert.subject) === JSON.stringify(cert.issuer);
  const issuerCert = cert.issuerCertificate;
  const loops = !issuerCert || issuerCert === cert || (issuerCert.raw && cert.raw && issuerCert.raw.equals(cert.raw));
  const parsed = new Date(cert.valid_to);
  return {
    subject: nameOf(cert.subject),
    issuer: nameOf(cert.issuer),
    selfSigned: same && loops,
    validTo: Number.isNaN(parsed.getTime()) ? '' : parsed.toISOString().slice(0, 10),
    fingerprint: formatFingerprint(createHash('sha256').update(cert.raw).digest()),
  };
}

/**
 * The pinned gateway certificate. Stored outside the settings form on purpose: only
 * Test connection writes it, so a posted form can never plant one.
 */
export function readPin(db) {
  const raw = db.getSetting(PIN_KEY);
  if (!raw) return null;
  try {
    const pin = JSON.parse(raw);
    return pin && typeof pin === 'object' && !Array.isArray(pin) && pin.fingerprint ? pin : null;
  } catch {
    return null;
  }
}

export function writePin(db, pin) {
  const { fingerprint, host, port, subject, issuer, validTo, pinnedAt } = pin;
  db.setSetting(PIN_KEY, JSON.stringify({ fingerprint, host, port, subject, issuer, validTo, pinnedAt }));
}

/** A pin only counts for the address it was taken from. */
export function pinApplies(pin, host, port) {
  if (!pin) return false;
  return String(pin.host).toLowerCase() === String(host).toLowerCase() && Number(pin.port) === Number(port);
}

/** The database text for a message's TLS facts; null when TLS was not in play. */
export function tlsRecord(tls) {
  if (tls === null || tls === undefined) return null;
  if (!tls.used) return '{"tls":false}';
  return JSON.stringify({ tls: true, protocol: tls.protocol, cipher: tls.cipher });
}

export function parseTlsRecord(text) {
  if (!text) return null;
  let v;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (!v || typeof v !== 'object') return null;
  if (v.tls === false) return { tls: false };
  if (v.tls === true) return { tls: true, protocol: v.protocol, cipher: v.cipher };
  return null;
}

// The certificate and key Tinpost offers to the gateway, read at use time. The result
// is kept until either file changes (path, mtime or size), so a renewed file is picked
// up on the next connection and an unchanged one is not parsed again.
const serverTlsCache = new Map();

function fileStamp(path) {
  try {
    const st = statSync(path);
    return `${st.mtimeMs}:${st.size}`;
  } catch (err) {
    return `error:${err.code || 'unreadable'}`;
  }
}

/**
 * Load the server certificate and private key for inbound STARTTLS.
 * Returns `{ ok: true, cert, key, subject, validTo, fingerprint }` or
 * `{ ok: false, reason }`. A reason is plain text and never contains file contents.
 */
export function loadServerTls(certPath, keyPath) {
  const id = `${certPath}\0${fileStamp(certPath)}\0${keyPath}\0${fileStamp(keyPath)}`;
  const hit = serverTlsCache.get(`${certPath}\0${keyPath}`);
  if (hit && hit.id === id) return hit.result;
  const result = readServerTls(certPath, keyPath);
  serverTlsCache.set(`${certPath}\0${keyPath}`, { id, result });
  return result;
}

function readServerTls(certPath, keyPath) {
  if (!certPath || !keyPath) return { ok: false, reason: 'no certificate and key files are set' };
  const read = (path) => {
    try {
      return { text: readFileSync(path, 'utf8') };
    } catch (err) {
      return { reason: `cannot read ${cleanText(path)}: ${cleanText(err.code || 'unreadable')}` };
    }
  };
  const c = read(certPath);
  if (c.reason) return { ok: false, reason: c.reason };
  const k = read(keyPath);
  if (k.reason) return { ok: false, reason: k.reason };

  const first = c.text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/);
  if (!first) return { ok: false, reason: `no certificate found in ${cleanText(certPath)}` };
  if (!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(k.text)) return { ok: false, reason: `no private key found in ${cleanText(keyPath)}` };

  let x509;
  try {
    x509 = new X509Certificate(first[0]);
  } catch {
    return { ok: false, reason: `no usable certificate in ${cleanText(certPath)}` };
  }
  try {
    tls.createSecureContext({ cert: c.text, key: k.text });
  } catch (err) {
    const msg = String(err.message || '');
    if (/mismatch|key values/i.test(msg)) return { ok: false, reason: 'the key does not match the certificate' };
    return { ok: false, reason: `the certificate or key cannot be used (${cleanText(msg).slice(0, 120)})` };
  }
  const subject = cleanText((x509.subject.match(/^CN=(.*)$/m) || [])[1] || x509.subject.split('\n')[0]);
  return {
    ok: true,
    cert: c.text,
    key: k.text,
    subject,
    validTo: new Date(x509.validTo).toISOString().slice(0, 10),
    fingerprint: formatFingerprint(createHash('sha256').update(x509.raw).digest()),
  };
}
