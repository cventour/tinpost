import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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
