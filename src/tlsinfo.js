import { createHash } from 'node:crypto';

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
