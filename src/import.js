import { existsSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { basename, resolve } from 'node:path';
import { ImportRejected } from './delivery.js';
import { sanitiseUploadName } from './parse.js';

/** A byte count as megabytes, for the one message that names the limit. */
export function limitLabel(bytes) {
  const mb = bytes / (1024 * 1024);
  return mb >= 1 ? `${Number.isInteger(mb) ? mb : mb.toFixed(1)} MB` : `${bytes} bytes`;
}

/**
 * Text safe to print on a terminal: C0 controls, DEL and C1 controls removed, so an
 * encoded-word subject or a file name cannot carry an escape sequence to the screen.
 */
export function stripControls(text) {
  return String(text ?? '').replace(/[\u0000-\u001f\u007f-\u009f]/g, '');
}

/**
 * Import one file's bytes and describe what happened, in the shape both the web page
 * and the command line print. A file that cannot be imported is a result, never an
 * exception, so one bad file cannot stop the rest of a batch.
 *
 * @param {import('./delivery.js').Delivery} delivery
 * @param {Buffer} buf
 * @param {{ name: string, mailbox: string, maxSize: number, keepDate?: boolean, scan?: boolean,
 *           unread?: boolean, sourceIp?: string|null }} opts
 * @returns {Promise<{ filename: string, ok: boolean, subject: string, result: string, id: number|null }>}
 */
export async function importBuffer(delivery, buf, { name, mailbox, maxSize, keepDate = true, scan = false, unread = true, sourceIp = null }) {
  const filename = sanitiseUploadName(name);
  const fail = (result) => ({ filename, ok: false, subject: '', result, id: null });
  if (buf.length > maxSize) return fail(`larger than the ${limitLabel(maxSize)} limit`);
  try {
    const out = await delivery.deliverImported(buf, { mailbox, keepDate, scan, unread, sourceName: filename, sourceIp });
    return {
      filename,
      ok: true,
      subject: out.subject ?? '',
      result: out.icap ? `imported · ICAP: ${out.icap.status}${out.icap.detail ? ` (${out.icap.detail})` : ''}` : 'imported',
      id: out.id,
    };
  } catch (err) {
    if (err instanceof ImportRejected) return fail(err.message.replace(/larger than the size limit \(\d+ bytes\)/, `larger than the ${limitLabel(maxSize)} limit`));
    return fail(`could not import: ${err?.message ?? err}`);
  }
}

/** Import a file from disk. The path is only ever opened for reading; the name shown is its base name. */
export async function importPath(delivery, path, opts) {
  const filename = sanitiseUploadName(basename(path));
  let info;
  try {
    info = await stat(path);
  } catch (err) {
    return { filename: path, ok: false, subject: '', result: err.code === 'ENOENT' ? 'file not found' : `cannot read: ${err.message}`, id: null };
  }
  if (!info.isFile()) return { filename: path, ok: false, subject: '', result: 'not a regular file', id: null };
  if (info.size > opts.maxSize) {
    return { filename, ok: false, subject: '', result: `larger than the ${limitLabel(opts.maxSize)} limit`, id: null };
  }
  let buf;
  try {
    buf = await readFile(path);
  } catch (err) {
    return { filename: path, ok: false, subject: '', result: `cannot read: ${err.message}`, id: null };
  }
  return importBuffer(delivery, buf, { ...opts, name: filename });
}

/**
 * `tinpost import <mailbox> <files...>`. Opens the data directory and nothing else:
 * no listener, no relay. Returns the process exit code (0 only when every file went in)
 * so a test can call it without spawning anything.
 *
 * @param {{ mailbox?: string, files?: string[], dataDir?: string, maxSize?: number, scan?: boolean, keepDate?: boolean, unread?: boolean }} args
 * @param {{ out?: (line: string) => void, err?: (line: string) => void, logger?: object }} [io]
 */
export async function runImport(args, { out: rawOut = console.log, err: rawErr = console.error, logger = { info() {}, error: (m) => console.error(m) } } = {}) {
  // Everything printed passes through here: subjects, file names and result text come
  // from files, and must not be able to drive the terminal.
  const out = (line) => rawOut(stripControls(line));
  const err = (line) => rawErr(stripControls(line));
  const log = { ...logger, error: (m) => logger.error?.(stripControls(m)) };

  const [{ loadConfig }, { Db, normaliseAddress, ADDR_RE }, { BlobStore }, { Delivery }, { Scanner }, { Timeline }] = await Promise.all([
    import('./config.js'),
    import('./db.js'),
    import('./blobstore.js'),
    import('./delivery.js'),
    import('./scan.js'),
    import('./timeline.js'),
  ]);

  const mailbox = normaliseAddress(args.mailbox);
  if (!ADDR_RE.test(mailbox)) {
    err(`"${args.mailbox ?? ''}" does not look like an email address.`);
    return 2;
  }
  if (!args.files?.length) {
    err('Give at least one file to import.');
    return 2;
  }

  // loadConfig creates the data directory, so a mistyped --data-dir would quietly start
  // a new empty lab. A directory named on the command line has to exist already; the
  // default location is still created on first use.
  if (args.dataDir !== undefined) {
    const dir = resolve(args.dataDir);
    if (!existsSync(dir)) {
      err(`The data directory ${dir} does not exist. Check --data-dir; nothing was created.`);
      return 2;
    }
  }

  const config = loadConfig({ dataDir: args.dataDir, maxSize: args.maxSize });
  const db = new Db(config.dbPath);
  try {
    const delivery = new Delivery({
      db,
      blobs: new BlobStore(config),
      maxSize: config.maxSize,
      // Built either way and used only when --scan asks; it reads the ICAP settings
      // saved on the admin page, and does nothing while scanning is switched off there.
      scanner: new Scanner({ db, logger: log }),
      logger: log,
      timeline: new Timeline(db),
    });

    let failed = 0;
    for (const path of args.files) {
      const r = await importPath(delivery, path, {
        mailbox,
        maxSize: config.maxSize,
        keepDate: args.keepDate !== false,
        scan: !!args.scan,
        unread: args.unread !== false,
      });
      if (r.ok) out(`${r.filename}: ${r.result} (message #${r.id}${r.subject ? `, "${r.subject}"` : ''})`);
      else {
        failed += 1;
        err(`${r.filename}: rejected, ${r.result}`);
      }
    }
    return failed ? 1 : 0;
  } finally {
    db.close();
  }
}
