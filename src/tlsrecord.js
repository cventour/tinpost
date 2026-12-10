// The stored form of a message's TLS facts. No imports: Inspect reads it and must stay offline.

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
