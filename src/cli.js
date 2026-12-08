#!/usr/bin/env node
import { parseArgs } from 'node:util';

// node:sqlite is what lets Tinpost avoid a compiled dependency. If it is
// missing the user is on an older Node, and a stack trace would not explain that.
try {
  await import('node:sqlite');
} catch {
  console.error(
    `Tinpost needs Node 22.5 or newer (Node 24 LTS recommended) for its built-in SQLite support.\n` +
      `You are running ${process.version}. Install a newer Node and try again.`,
  );
  process.exit(1);
}

const USAGE = `Tinpost — a self-contained lab mail server with webmail.

Usage:
  tinpost serve [options]
  tinpost import <mailbox> <file.eml...> [options]

Options:
  --smtp-port <n>        SMTP listen port (default 2525; port 25 needs root on Unix)
  --http-port <n>        Web listen port (default 8025)
  --host <addr>          Address to bind (default 127.0.0.1; use 0.0.0.0 to expose
                         on an isolated lab network — every mailbox becomes readable)
  --data-dir <path>      Where the database and stored files live
  --max-size <bytes>     Largest accepted message (default 26214400, i.e. 25 MB)
  -h, --help             Show this help
  -v, --version          Show the version

Import:
  Puts .eml files into a mailbox byte for byte. Nothing is sent, relayed or looked
  up, and no listener is started: it only opens the data directory (--data-dir,
  which must already exist) and takes --max-size as serve does: files over the
  limit are refused.
  Files that are not RFC 822 (an Outlook .msg, say) are refused with a reason and
  the rest still import; the exit status is non-zero if any file was refused.
  A running serve does not hear about it, so reload the inbox to see the messages.

  --scan                 Also scan attachments with ICAP (the settings saved on the
                         admin page), whatever the per-domain settings say. The
                         verdict is recorded; the sample is kept whatever it
                         says. Off by default.
  --no-keep-date         Date the messages now instead of by their own Date header
                         (the inbox keeps the order messages were added either way)
  --mark-read            Store the messages as already read (default: unread)

Every domain is accepted by default; switch to an allowlist on the admin page.
`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    'smtp-port': { type: 'string' },
    'http-port': { type: 'string' },
    host: { type: 'string' },
    'data-dir': { type: 'string' },
    'max-size': { type: 'string' },
    scan: { type: 'boolean' },
    'no-keep-date': { type: 'boolean' },
    'mark-read': { type: 'boolean' },
    help: { type: 'boolean', short: 'h' },
    version: { type: 'boolean', short: 'v' },
  },
});

if (values.help) {
  console.log(USAGE);
  process.exit(0);
}

if (values.version) {
  const { readFileSync } = await import('node:fs');
  const { fileURLToPath } = await import('node:url');
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  console.log(pkg.version);
  process.exit(0);
}

const command = positionals[0] ?? 'serve';

if (command === 'import') {
  const { runImport } = await import('./import.js');
  const [, mailbox, ...files] = positionals;
  process.exit(
    await runImport({
      mailbox,
      files,
      dataDir: values['data-dir'],
      maxSize: sizeFlag(),
      scan: values.scan,
      keepDate: !values['no-keep-date'],
      unread: !values['mark-read'],
    }),
  );
}

if (command !== 'serve') {
  console.error(`Unknown command "${command}".\n\n${USAGE}`);
  process.exit(1);
}

function intFlag(name) {
  const raw = values[name];
  if (raw === undefined) return undefined;
  const n = Number.parseInt(raw, 10);
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    console.error(`--${name} must be a number between 0 and 65535, got "${raw}"`);
    process.exit(1);
  }
  return n;
}

function sizeFlag() {
  const raw = values['max-size'];
  if (raw === undefined) return undefined;
  const n = Number.parseInt(raw, 10);
  if (!Number.isInteger(n) || n <= 0) {
    console.error(`--max-size must be a positive number of bytes, got "${raw}"`);
    process.exit(1);
  }
  return n;
}

const { start } = await import('./index.js');

let instance;
try {
  instance = await start({
    smtpPort: intFlag('smtp-port'),
    httpPort: intFlag('http-port'),
    host: values.host,
    dataDir: values['data-dir'],
    maxSize: sizeFlag(),
  });
} catch (err) {
  if (err?.code === 'EADDRINUSE') {
    console.error(`Port already in use: ${err.port}. Pick another with --smtp-port / --http-port.`);
  } else if (err?.code === 'EACCES') {
    console.error(
      `Permission denied binding port ${err.port}. Ports below 1024 need root on macOS and Linux — ` +
        `use the default 2525, or run with elevated privileges.`,
    );
  } else {
    console.error(`Failed to start: ${err?.message ?? err}`);
  }
  process.exit(1);
}

const { config, db, ports, portNotice, privilege } = instance;
const { icapConfig, icapAddress } = await import('./scan.js');
const icap = icapConfig(db);
const displayHost = config.host === '0.0.0.0' || config.host === '::' ? 'localhost' : config.host;

console.log(`
  Tinpost is running.

  Webmail   http://${displayHost}:${ports.http}
  Admin     http://${displayHost}:${ports.http}/admin   (no password)
  SMTP      ${config.host}:${ports.smtp}${ports.smtp === 25 ? '      ' : '   '}(any credentials, no TLS)
  Data      ${config.dataDir}${
  icap.enabled
    ? `\n  Scanning  ${icapAddress(icap)}   (attachments, ${icap.failMode === 'open' ? 'delivered if the scanner is down' : 'refused if the scanner is down'})`
    : ''
}
`);

if (config.host !== '127.0.0.1' && config.host !== 'localhost' && config.host !== '::1') {
  console.log(
    `  Warning: bound to ${config.host}, not loopback. Tinpost has no passwords at all:\n` +
      `  anyone who can reach this host can read every mailbox, change these settings and\n` +
      `  delete all mail. Only do this on an isolated lab network.\n`,
  );
}

if (portNotice) {
  console.log(`  ${portNotice.headline}`);
  console.log(`  ${portNotice.detail}\n`);
} else if (privilege?.root) {
  console.log('  Running as root, so the standard SMTP port 25 is in use.\n');
}

console.log('  Press Ctrl+C to stop.\n');

let stopping = false;
async function shutdown(signal) {
  if (stopping) return;
  stopping = true;
  console.log(`\nStopping (${signal})...`);
  try {
    await instance.stop();
  } catch (err) {
    console.error(`Error during shutdown: ${err?.message ?? err}`);
  }
  process.exit(0);
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
