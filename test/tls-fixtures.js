import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import net from 'node:net';
import tls from 'node:tls';

/**
 * Throwaway test certificates, made with the system openssl at test time.
 * Nothing here is a real key and nothing touches the machine's trust store.
 *
 * Returns PEM strings: { ca, leaf, wrongName, selfSigned, selfSigned2, expired, hostile }
 * where each leaf is `{ cert, key }` and `ca` is `{ cert, key }` too.
 */
let cached;
export function makeCerts() {
  if (cached) return cached;
  const dir = mkdtempSync(join(tmpdir(), 'tinpost-certs-'));
  const run = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
  const read = (f) => readFileSync(join(dir, f), 'utf8');
  const ext = (name, san) => writeFileSync(join(dir, name), `subjectAltName=${san}\nbasicConstraints=CA:FALSE\n`);

  try {
    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '3650', '-subj', '/CN=Tinpost Test CA',
      '-addext', 'basicConstraints=critical,CA:TRUE');

    // A leaf signed by the test CA. `days` of 0 gives an already-expired one via -startdate/-enddate.
    const leaf = (name, subj, san, { expired = false } = {}) => {
      ext(`${name}.ext`, san);
      run('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', subj);
      if (expired) {
        // No -startdate on LibreSSL's x509; sign through `ca` with explicit dates instead.
        writeFileSync(join(dir, 'ca.cnf'), `[ca]\ndefault_ca=c\n[c]\ndatabase=${dir}/index.txt\nnew_certs_dir=${dir}\nserial=${dir}/serial\ndefault_md=sha256\npolicy=p\ncopy_extensions=none\nx509_extensions=x\n[p]\ncommonName=supplied\n[x]\nsubjectAltName=${san}\nbasicConstraints=CA:FALSE\n`);
        writeFileSync(join(dir, 'index.txt'), '');
        writeFileSync(join(dir, 'serial'), '01\n');
        run('ca', '-batch', '-config', 'ca.cnf', '-cert', 'ca.crt', '-keyfile', 'ca.key', '-in', `${name}.csr`, '-out', `${name}.crt`,
          '-startdate', '20200101000000Z', '-enddate', '20200102000000Z', '-notext');
      } else {
        run('x509', '-req', '-in', `${name}.csr`, '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', `${name}.crt`, '-days', '3650', '-extfile', `${name}.ext`);
      }
      return { cert: read(`${name}.crt`), key: read(`${name}.key`) };
    };

    const self = (name, cn) => {
      run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.crt`, '-days', '3650', '-subj', `/CN=${cn}`,
        '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1');
      return { cert: read(`${name}.crt`), key: read(`${name}.key`) };
    };

    cached = {
      ca: { cert: read('ca.crt'), key: read('ca.key') },
      leaf: leaf('leaf', '/CN=localhost', 'DNS:localhost,IP:127.0.0.1'),
      wrongName: leaf('wrong', '/CN=gateway.example.test', 'DNS:gateway.example.test'),
      selfSigned: self('self1', 'localhost'),
      selfSigned2: self('self2', 'localhost'),
      expired: leaf('expired', '/CN=localhost', 'DNS:localhost,IP:127.0.0.1', { expired: true }),
      // A CN carrying markup and a control character, to prove certificate text is untrusted.
      hostile: leaf('hostile', '/CN=<script>alert(1)<\\/script>\x07evil', 'DNS:localhost,IP:127.0.0.1'),
    };
    return cached;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Present a certificate from a throwaway local TLS server and return what a client sees. */
export async function peerCertificateOf({ cert, key }) {
  const server = tls.createServer({ cert, key }, (s) => s.end());
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    return await new Promise((resolve, reject) => {
      const c = tls.connect({ port: server.address().port, host: '127.0.0.1', rejectUnauthorized: false }, () => {
        const peer = c.getPeerCertificate(true);
        c.destroy();
        resolve(peer);
      });
      c.on('error', reject);
    });
  } finally {
    await new Promise((r) => server.close(r));
  }
}

/**
 * A stand-in gateway for the relay client's TLS tests: a small SMTP server on a raw
 * socket, so the test sees every command exactly as it arrived and whether it came
 * inside TLS. (smtp-server hides both.)
 *
 *   cert, key         what it presents after STARTTLS (needed when starttls is true)
 *   starttls          advertise STARTTLS and upgrade when asked
 *   auth              { user, pass }: advertise AUTH PLAIN and check it
 *   breakHandshake    answer 220 to STARTTLS, then send garbage and close
 *   stallHandshake    answer 220 to STARTTLS, then say nothing
 *   dropOnStarttls    destroy the socket on receiving STARTTLS, before any reply
 *   (gw.swapCert({ cert, key }) changes the certificate for later upgrades)
 *   port              listen here instead of on a free port (to put another certificate at the same address)
 *   reject            refuse every recipient with a 550
 *   starttlsReply     answer STARTTLS with this line instead of 220 (and do not upgrade)
 *   maxVersion        the highest TLS version the gateway will speak, e.g. 'TLSv1.1'
 *   failSecondEhlo    answer the EHLO that follows the upgrade with a 421
 *
 * `log` is every command line in order, `{ line, secure }`; AUTH lines are logged as
 * the verb and mechanism only. `commands` is the same as plain strings. `passwords`
 * holds every password that reached AUTH, decoded.
 */
export async function startTlsGateway({ cert: initialCert, key: initialKey, starttls = false, auth = null, breakHandshake = false, stallHandshake = false, port = 0, reject = false, starttlsReply = null, maxVersion = null, failSecondEhlo = false, dropOnStarttls = false } = {}) {
  let { cert, key } = { cert: initialCert, key: initialKey };
  const log = [];
  const received = [];
  const passwords = [];
  const sockets = new Set();
  let upgraded = 0;
  let connections = 0;
  let protocol;
  let cipher;

  const server = net.createServer((raw) => {
    sockets.add(raw);
    connections += 1;
    raw.on('close', () => sockets.delete(raw));
    raw.on('error', () => {});
    let socket = raw;
    let secure = false;
    let buf = '';
    let data = null; // chunks while in DATA
    let msg = { from: '', to: [] };

    const reply = (text) => socket.write(`${text}\r\n`);

    const handleLine = (line) => {
      const verb = line.split(' ')[0].toUpperCase();
      log.push({ line: verb === 'AUTH' ? line.split(' ').slice(0, 2).join(' ') : line, secure });
      if ((verb === 'EHLO' || verb === 'HELO') && secure && failSecondEhlo) {
        reply('421 Service not available');
        socket.end();
      } else if (verb === 'EHLO' || verb === 'HELO') {
        const lines = ['stub'];
        if (starttls && !secure) lines.push('STARTTLS');
        if (auth) lines.push('AUTH PLAIN');
        lines.push('8BITMIME');
        lines.forEach((l, i) => reply(`250${i === lines.length - 1 ? ' ' : '-'}${l}`));
      } else if (verb === 'STARTTLS') {
        if (!starttls || secure) return reply('502 Not available');
        if (dropOnStarttls) return raw.destroy();
        if (starttlsReply) return reply(starttlsReply);
        reply('220 Ready to start TLS');
        if (breakHandshake || stallHandshake) {
          // Whatever the client sends from here on is the start of a TLS handshake, not
          // commands. Its random bytes can contain a CRLF, which would be logged as a line.
          raw.removeAllListeners('data');
          raw.on('data', () => {});
        }
        if (breakHandshake) {
          raw.write('this is not a TLS handshake\r\n');
          raw.end();
          return;
        }
        if (stallHandshake) return;
        raw.removeAllListeners('data');
        const tlsSocket = new tls.TLSSocket(raw, { isServer: true, cert, key, ...(maxVersion ? { maxVersion, minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' } : {}) });
        tlsSocket.on('error', () => {});
        tlsSocket.on('secure', () => {
          upgraded += 1;
          protocol = tlsSocket.getProtocol();
          cipher = tlsSocket.getCipher()?.name;
        });
        socket = tlsSocket;
        secure = true;
        buf = '';
        tlsSocket.on('data', onData);
      } else if (verb === 'AUTH') {
        const parts = line.split(' ');
        const [, user, pass] = Buffer.from(parts[2] ?? '', 'base64').toString().split('\0');
        passwords.push(pass);
        if (user === auth?.user && pass === auth?.pass) reply('235 2.7.0 Authentication successful');
        else reply('535 5.7.8 Authentication credentials invalid');
      } else if (verb === 'MAIL') {
        msg = { from: (line.match(/<([^>]*)>/) ?? [])[1] ?? '', to: [] };
        reply('250 OK');
      } else if (verb === 'RCPT') {
        if (reject) return reply('550 5.7.1 Relaying denied by policy');
        msg.to.push((line.match(/<([^>]*)>/) ?? [])[1] ?? '');
        reply('250 OK');
      } else if (verb === 'DATA') {
        data = [];
        reply('354 End data with <CR><LF>.<CR><LF>');
      } else if (verb === 'QUIT') {
        reply('221 Bye');
        socket.end();
      } else {
        reply('250 OK');
      }
    };

    function onData(chunk) {
      if (data) {
        data.push(chunk);
        const all = Buffer.concat(data);
        const end = all.indexOf('\r\n.\r\n');
        if (end === -1) return;
        received.push({ ...msg, raw: all.subarray(0, end + 2), secure });
        data = null;
        reply('250 2.0.0 Queued');
        const rest = all.subarray(end + 5).toString('latin1');
        if (rest) onData(Buffer.from(rest, 'latin1'));
        return;
      }
      buf += chunk.toString('latin1');
      let i;
      while (!data && (i = buf.indexOf('\r\n')) !== -1) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 2);
        handleLine(line);
        if (socket !== raw && !secure) break;
      }
      // Anything left over belongs to the DATA state the loop just entered.
      if (data && buf) {
        const rest = Buffer.from(buf, 'latin1');
        buf = '';
        onData(rest);
      }
    }

    raw.on('data', onData);
    reply('220 stub ESMTP');
  });
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));

  return {
    port: server.address().port,
    /** Present another certificate to every STARTTLS upgrade from now on, on the same listener. */
    swapCert(next) {
      ({ cert, key } = next);
    },
    log,
    get commands() {
      return log.map((e) => e.line);
    },
    received,
    passwords,
    get connections() {
      return connections;
    },
    get upgraded() {
      return upgraded;
    },
    get protocol() {
      return protocol;
    },
    get cipher() {
      return cipher;
    },
    /** Resolves once every connection to the gateway has closed, i.e. the client is done. */
    async idle(limit = 3000) {
      const until = Date.now() + limit;
      while (sockets.size && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
    },
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}
