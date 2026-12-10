import { Readable } from 'node:stream';
import { createHash, randomBytes } from 'node:crypto';
import { createWriteStream } from 'node:fs';
import { open, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { pipeline } from 'node:stream/promises';
import { normaliseAddress, domainOf, ADDR_RE } from '../db.js';
import { htmlToText, sanitiseUploadName, checkRfc822 } from '../parse.js';
import { ScanRejected } from '../scan.js';
import { relayConfig, isLocalSender } from '../relay.js';
import { inspectMessage, iocsToText } from '../inspect.js';
import { importBuffer, limitLabel } from '../import.js';

export const ADDR_COOKIE = 'mb_addr';
const IMPORT_MAX_FILES = 20;
/** The most file content one import request may carry: four files' worth, whatever the count. */
const importByteCap = (maxSize) => 4 * maxSize;
// Checked by default on the page: keep the original Date, mark unread. Scanning is opt-in.
const IMPORT_DEFAULTS = { keepDate: true, scan: false, unread: true };

/** Select a mailbox for this browser. Identity, not authentication — by design. */
export function setMailboxCookie(reply, addr) {
  reply.setCookie(ADDR_COOKIE, addr, {
    path: '/',
    httpOnly: false,
    sameSite: 'lax',
    maxAge: 60 * 60 * 24 * 30,
  });
}

/** Read and discard the rest of an upload, so the request can move on to its next part. */
async function drain(stream) {
  for await (const chunk of stream) void chunk;
}

/** The first megabyte of a spooled file, which is all the RFC 822 check ever looks at. */
async function readHead(path, size) {
  const fh = await open(path, 'r');
  try {
    const buf = Buffer.alloc(Math.min(size, 1024 * 1024));
    const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await fh.close();
  }
}

export async function registerMailRoutes(app) {
  const { db, blobs, delivery, config, portNotice, timeline } = app.mb;

  /**
   * The address in the cookie. Identity, not authentication — by design.
   *
   * @fastify/cookie already percent-decodes the value, so it is used as-is: a
   * second decode here would unescape a value twice and let a doubly-encoded
   * cookie through.
   */
  function addrOf(req) {
    const a = normaliseAddress(req.cookies?.[ADDR_COOKIE]);
    return ADDR_RE.test(a) ? a : null;
  }

  function requireAddr(req, reply) {
    const a = addrOf(req);
    if (!a) {
      reply.redirect('/');
      return null;
    }
    return a;
  }

  // ---------- entry ----------

  app.get('/', (req, reply) => {
    const addr = addrOf(req);
    if (addr && req.query.switch === undefined) return reply.redirect('/mail');
    return reply.view('login', {
      addr,
      error: null,
      policy: db.getAcceptPolicy(),
      domains: db.listDomains(),
      portNotice,
      smtpPort: config.smtpPort,
    });
  });

  app.post('/', (req, reply) => {
    const addr = normaliseAddress(req.body?.address);
    if (!ADDR_RE.test(addr)) {
      return reply.code(400).view('login', {
        addr: null,
        error: 'That does not look like an email address.',
        policy: db.getAcceptPolicy(),
        domains: db.listDomains(),
        portNotice,
        smtpPort: config.smtpPort,
      });
    }
    setMailboxCookie(reply, addr);
    return reply.redirect('/mail');
  });

  /**
   * Every address this instance has seen, for completing the entry field.
   *
   * There is nothing to withhold here: a mailbox is readable by anyone who can reach
   * this port, so listing the names costs nothing and saves the operator retyping an
   * address they invented three scenarios ago.
   */
  app.get('/api/mailboxes', (req, reply) => {
    const q = normaliseAddress(req.query.q ?? '');
    const all = db.listMailboxes().map((m) => m.address);
    const matches = q
      ? all
          .filter((a) => a.includes(q))
          // An address starting with what was typed is the better guess, so it leads.
          .sort((a, b) => Number(b.startsWith(q)) - Number(a.startsWith(q)) || a.localeCompare(b))
      : all;
    return reply.send({ addresses: matches.slice(0, 20) });
  });

  app.post('/signout', (req, reply) => {
    reply.clearCookie(ADDR_COOKIE, { path: '/' });
    return reply.redirect('/');
  });

  // ---------- mailbox ----------

  app.get('/mail', (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;
    const folder = req.query.folder === 'sent' ? 'sent' : 'inbox';
    const messages = folder === 'sent' ? db.listSent(addr) : db.listInbox(addr);
    return reply.view('inbox', {
      addr,
      folder,
      messages: messages.map((m) => decorate(m, db)),
      unread: db.unreadCount(addr),
      maxId: messages.length ? Math.max(...messages.map((m) => m.id)) : 0,
      maxSize: config.maxSize,
      maxFiles: IMPORT_MAX_FILES,
    });
  });

  /** Rows newer than `sinceId`, as JSON. Used by the live client and its fallback poll. */
  app.get('/api/mail/since', (req, reply) => {
    const addr = addrOf(req);
    if (!addr) return reply.code(401).send({ error: 'no mailbox selected' });
    const folder = req.query.folder === 'sent' ? 'sent' : 'inbox';
    const sinceId = Number.parseInt(req.query.since ?? '0', 10) || 0;
    const rows = folder === 'sent' ? db.listSent(addr, { sinceId }) : db.listInbox(addr, { sinceId });
    return reply.send({
      unread: db.unreadCount(addr),
      messages: rows.map((m) => summary(decorate(m, db))),
    });
  });

  /**
   * Live updates. An in-process event from delivery.js is forwarded here to
   * whoever is looking at an affected mailbox — the inbox updates without a
   * reload, the way a real webmail client behaves.
   */
  app.get('/api/stream', (req, reply) => {
    const addr = addrOf(req);
    if (!addr) return reply.code(401).send({ error: 'no mailbox selected' });

    reply.raw.writeHead(200, {
      'content-type': 'text/event-stream',
      'cache-control': 'no-cache, no-transform',
      connection: 'keep-alive',
      'x-accel-buffering': 'no',
    });
    reply.raw.write('retry: 3000\n\n');

    const onMessage = (msg) => {
      if (!msg.addresses.includes(addr)) return;
      reply.raw.write(`event: mail\ndata: ${JSON.stringify({ id: msg.id })}\n\n`);
    };
    delivery.on('message', onMessage);

    // Keeps intermediaries from closing an idle connection.
    const ping = setInterval(() => reply.raw.write(': ping\n\n'), 25000);

    const cleanup = () => {
      clearInterval(ping);
      delivery.off('message', onMessage);
    };
    req.raw.on('close', cleanup);
    req.raw.on('error', cleanup);
    return reply;
  });

  // ---------- one message ----------

  app.get('/mail/:id', async (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;
    const id = Number.parseInt(req.params.id, 10);
    if (!db.canAccess(addr, id)) return notFound(reply, addr);

    const m = db.getMessage(id);
    db.markSeen(addr, id);

    const view = ['html', 'text', 'source', 'inspect'].includes(req.query.view)
      ? req.query.view
      : m.html_hash
        ? 'html'
        : 'text';

    // The badge on the Inspect tab is the count of high findings, so the findings are
    // worked out on every page. That costs two small reads per attachment and one pass
    // over the headers and links, and no finding depends on SHA-1 or MD5, so those are
    // streamed only when the Inspect tab itself is open (and for the JSON export).
    const inspection = await inspectionFor(id, m, { hashes: view === 'inspect' });

    return reply.view('message', {
      addr,
      m: decorate(m, db),
      recipients: db.getRecipients(id),
      attachments: db.getAttachments(id, { includeInline: false }),
      view,
      inspection,
      iocText: iocsToText(inspection.iocs),
      folder: m.from_addr === addr ? 'sent' : 'inbox',
      fromTimeline: req.query.from === 'timeline',
    });
  });

  /** The Inspect breakdown as JSON, for Export .json and for other tools. */
  app.get('/mail/:id/inspect.json', async (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;
    const id = Number.parseInt(req.params.id, 10);
    if (!db.canAccess(addr, id)) return notFound(reply, addr);
    const m = db.getMessage(id);
    const inspection = await inspectionFor(id, m, { hashes: true });

    reply.type('application/json; charset=utf-8').header('x-content-type-options', 'nosniff');
    if (req.query.download !== undefined) {
      reply.header('content-disposition', `attachment; filename="message-${id}-inspect.json"`);
    }
    return reply.send(JSON.stringify(inspection, null, 2));
  });

  /** A slice of a stored blob. A missing or unreadable blob reads as empty, never as a 500. */
  async function readSlice(hash, start, length) {
    let fh;
    try {
      fh = await open(blobs.pathFor(hash), 'r');
      const { size } = await fh.stat();
      const from = Math.max(0, Math.min(start < 0 ? size + start : start, size));
      const want = Math.max(0, Math.min(length, size - from));
      const buf = Buffer.alloc(want);
      const { bytesRead } = await fh.read(buf, 0, want, from);
      return bytesRead === want ? buf : buf.subarray(0, bytesRead);
    } catch {
      return Buffer.alloc(0);
    } finally {
      await fh?.close().catch(() => {});
    }
  }

  /** SHA-1 and MD5 in one streamed pass; a large attachment is never held in memory. */
  async function streamHashes(hash) {
    const sha1 = createHash('sha1');
    const md5 = createHash('md5');
    try {
      await pipeline(blobs.openRead(hash), async function (chunks) {
        for await (const c of chunks) {
          sha1.update(c);
          md5.update(c);
        }
      });
    } catch {
      return { sha1: null, md5: null };
    }
    return { sha1: sha1.digest('hex'), md5: md5.digest('hex') };
  }

  /**
   * A stored message never changes (there is no UPDATE on messages, and ids come from
   * AUTOINCREMENT so are never reused), so its inspection is cached in a small LRU. The
   * key still carries the blob hashes and the configured domains, so an entry can never
   * be served for different content or after the IOC filter's domain list changes.
   * The cache holds results only; every request runs the mailbox access check before
   * it gets here, so a cached entry is never handed to a mailbox that cannot see it.
   */
  const inspectCache = new Map();
  const INSPECT_CACHE_MAX = 64;

  async function inspectionFor(id, m, { hashes }) {
    const labDomains = db.listDomains();
    const key = [id, m.raw_hash, m.html_hash ?? '', hashes ? 'full' : 'cheap', labDomains.join(',')].join('|');
    const hit = inspectCache.get(key);
    if (hit) {
      inspectCache.delete(key);
      inspectCache.set(key, hit);
      return hit;
    }
    const result = await computeInspection(id, m, { hashes, labDomains });
    inspectCache.set(key, result);
    if (inspectCache.size > INSPECT_CACHE_MAX) inspectCache.delete(inspectCache.keys().next().value);
    return result;
  }

  async function computeInspection(id, m, { hashes, labDomains }) {
    const rawHead = await readSlice(m.raw_hash, 0, 256 * 1024);
    const html = m.html_hash ? (await readSlice(m.html_hash, 0, 8 * 1024 * 1024)).toString('utf8') : null;
    const all = db.getAttachments(id, { includeInline: true });
    const rows = all.slice(0, 100);
    const attachments = [];
    for (const a of rows) {
      // Small files are read whole; larger ones by their first and last bytes, which is
      // where an archive keeps its first entries and its directory.
      const small = a.size_bytes <= 96 * 1024;
      const head = await readSlice(a.content_hash, 0, small ? 96 * 1024 : 32 * 1024);
      const tail = small ? Buffer.alloc(0) : await readSlice(a.content_hash, -(64 * 1024), 64 * 1024);
      attachments.push({
        id: a.id,
        filename: a.filename,
        contentType: a.content_type,
        size: a.size_bytes,
        sha256: a.content_hash,
        isInline: !!a.is_inline,
        head,
        tail,
        ...(hashes ? await streamHashes(a.content_hash) : {}),
      });
    }
    return inspectMessage({
      rawHead,
      from: { address: m.from_addr, name: m.from_name },
      html,
      attachments,
      attachmentsTotal: all.length,
      labDomains,
      message: m,
      events: db.getEventsForMessage(id),
    });
  }

  /**
   * The HTML part, served into a sandboxed iframe.
   *
   * A sandboxed frame has an opaque origin, so it can make no same-origin request
   * and 'self' in a CSP can never match it. Inline (cid:) images are therefore
   * embedded as data: URIs at serve time: the message document then needs no
   * subresource requests at all, and the CSP can deny every network source
   * outright. Lab mail is deliberately hostile, so nothing in it may run script
   * or reach the network.
   */
  app.get('/mail/:id/html', async (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;
    const id = Number.parseInt(req.params.id, 10);
    if (!db.canAccess(addr, id)) return notFound(reply, addr);
    const m = db.getMessage(id);
    if (!m?.html_hash) return reply.code(404).send('no html part');

    const html = await inlineCids((await blobs.read(m.html_hash)).toString('utf8'), id);

    return reply
      .type('text/html; charset=utf-8')
      .header(
        'content-security-policy',
        "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'",
      )
      .header('referrer-policy', 'no-referrer')
      .header('x-content-type-options', 'nosniff')
      .send(html);
  });

  /**
   * Replace cid: references with data: URIs read from the blob store. Anything
   * that is not a resolvable inline image becomes about:blank, so a remote URL
   * smuggled in where a cid was expected never survives.
   */
  async function inlineCids(html, messageId) {
    const MAX_INLINE = 4 * 1024 * 1024;
    const CID_RE = /(["'(])cid:([^"')\s]+)(["')])/gi;
    const found = [...html.matchAll(CID_RE)];
    if (!found.length) return html;

    const resolved = new Map();
    for (const [, , cid] of found) {
      const clean = safeDecode(cid).replace(/^<|>$/g, '');
      if (resolved.has(clean)) continue;
      const att = db.findInlineByCid(messageId, clean);
      if (!att || !/^image\//i.test(att.content_type || '') || att.size_bytes > MAX_INLINE) {
        resolved.set(clean, null);
        continue;
      }
      const content = await blobs.read(att.content_hash);
      resolved.set(clean, `data:${att.content_type};base64,${content.toString('base64')}`);
    }

    return html.replace(CID_RE, (match, open, cid, close) => {
      const uri = resolved.get(safeDecode(cid).replace(/^<|>$/g, ''));
      return `${open}${uri ?? 'about:blank'}${close}`;
    });
  }

  /**
   * Attachment download. Always a download, never a render: a neutral content type
   * plus an attachment disposition means a hostile attachment in a phishing lab
   * cannot execute in the reader's browser.
   */
  app.get('/mail/:id/attachment/:attId', (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;
    const id = Number.parseInt(req.params.id, 10);
    if (!db.canAccess(addr, id)) return notFound(reply, addr);
    const att = db.getAttachment(id, Number.parseInt(req.params.attId, 10));
    if (!att) return notFound(reply, addr);

    return reply
      .type('application/octet-stream')
      .header('content-disposition', contentDisposition(att.filename))
      .header('content-length', att.size_bytes)
      .header('x-content-type-options', 'nosniff')
      .header('content-security-policy', "default-src 'none'; sandbox")
      .send(blobs.openRead(att.content_hash));
  });

  /** The original message, for reading headers or feeding another tool. */
  app.get('/mail/:id/raw', async (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;
    const id = Number.parseInt(req.params.id, 10);
    if (!db.canAccess(addr, id)) return notFound(reply, addr);
    const m = db.getMessage(id);
    const download = req.query.download !== undefined;

    if (download) {
      return reply
        .type('message/rfc822')
        .header('content-disposition', contentDisposition(`message-${id}.eml`))
        .send(blobs.openRead(m.raw_hash));
    }
    return reply.type('text/plain; charset=utf-8').send(await blobs.read(m.raw_hash));
  });

  // ---------- import ----------

  /**
   * Import .eml files into the mailbox in the cookie, byte for byte. Nothing is sent,
   * relayed or looked up, and the accept policy does not apply: this is not mail
   * arriving, it is a sample being put on the shelf.
   */
  const importPage = (req, addr, { results = null, error = null, options = IMPORT_DEFAULTS } = {}) => ({
    addr,
    results,
    error,
    options,
    maxSize: config.maxSize,
    maxFiles: IMPORT_MAX_FILES,
    inDialog: false,
  });

  app.get('/import', (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;
    return reply.view('import', importPage(req, addr));
  });

  // No per-route bodyLimit: a body that is not multipart is buffered by Fastify, so it
  // gets the server-wide limit like every other route. Multipart is streamed and does
  // not count against it; its own caps are enforced below as the bytes arrive.
  app.post('/import', async (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;
    const wantsJson = String(req.headers.accept ?? '').includes('application/json');

    const respond = (code, ctx) => {
      if (wantsJson) return reply.code(code).send({ mailbox: addr, error: ctx.error ?? null, results: ctx.results ?? [] });
      return reply.code(code).view('import', importPage(req, addr, ctx));
    };

    if (!req.isMultipart()) return respond(400, { error: 'Choose at least one .eml file to import.' });

    // Fields and files can arrive in any order, so each file is spooled to a temp file
    // (never held whole while it uploads), checked, and only imported once every option
    // has been read. A file that is refused leaves nothing behind: the blob store is
    // written only by the import itself, and every temp file is removed on the way out,
    // whether the request finished, failed or was abandoned.
    const cap = importByteCap(config.maxSize);
    const fields = {};
    const entries = []; // in upload order: a finished row, or a spooled file waiting for the options
    const spooled = new Set();
    let streamed = 0;
    let capped = false;
    const rejected = (filename, result) => ({ filename, ok: false, subject: '', result, id: null });
    let tooMany = false;
    try {
      // An oversize file is that file's problem (it is reported by name), not the batch's.
      for await (const part of req.parts({ throwFileSizeLimit: false })) {
        if (part.type !== 'file') {
          fields[part.fieldname] = part.value;
          continue;
        }
        if (!part.filename) {
          await part.toBuffer().catch(() => {});
          continue;
        }
        const name = sanitiseUploadName(part.filename);
        const overCap = `request too large, up to ${limitLabel(cap)} per import`;
        if (capped) {
          await drain(part.file);
          entries.push({ row: rejected(name, overCap) });
          continue;
        }

        const path = join(config.tmpDir, `import-${Date.now()}-${randomBytes(8).toString('hex')}`);
        spooled.add(path);
        let size = 0;
        await pipeline(
          part.file,
          async function* (chunks) {
            for await (const chunk of chunks) {
              if (capped) continue; // keep reading so the upload ends, but write nothing more
              if (streamed + chunk.length > cap) {
                capped = true;
                continue;
              }
              streamed += chunk.length;
              size += chunk.length;
              yield chunk;
            }
          },
          createWriteStream(path),
        );

        let row = null;
        if (capped) row = rejected(name, overCap);
        else if (part.file.truncated) row = rejected(name, `larger than the ${limitLabel(config.maxSize)} limit`);
        else {
          const reason = checkRfc822(await readHead(path, size));
          if (reason) row = rejected(name, reason);
        }
        if (row) {
          await rm(path, { force: true });
          spooled.delete(path);
          entries.push({ row });
        } else {
          entries.push({ name, path });
        }
      }
    } catch (err) {
      // Past the file-count limit the parser stops; what came before is still imported.
      if (err?.code !== 'FST_FILES_LIMIT') {
        await Promise.all([...spooled].map((p) => rm(p, { force: true })));
        throw err;
      }
      tooMany = true;
    }

    // Unchecked checkboxes are not sent at all, so a form that says it carries the
    // options (the hidden marker) reads absent as off; a script posting only files gets
    // the defaults.
    const options = fields.options === '1'
      ? { keepDate: fields.keepDate !== undefined, scan: fields.scan !== undefined, unread: fields.unread !== undefined }
      : IMPORT_DEFAULTS;

    const all = [];
    try {
      for (const e of entries) {
        if (e.row) {
          all.push(e.row);
          continue;
        }
        all.push(await importBuffer(delivery, await readFile(e.path), { name: e.name, mailbox: addr, maxSize: config.maxSize, ...options, sourceIp: req.ip }));
        await rm(e.path, { force: true });
        spooled.delete(e.path);
      }
    } finally {
      await Promise.all([...spooled].map((p) => rm(p, { force: true })));
    }
    if (tooMany) all.push(rejected('(further files)', `too many files, up to ${IMPORT_MAX_FILES} at a time`));
    if (!all.length) return respond(400, { error: 'Choose at least one .eml file to import.', options });
    return respond(all.some((r) => r.ok) ? 200 : 422, { results: all, options });
  });

  // ---------- compose ----------

  app.get('/compose', (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;

    const replyTo = req.query.reply ? Number.parseInt(req.query.reply, 10) : null;
    const all = req.query.all !== undefined;
    let draft = { to: '', cc: '', subject: '', text: '', inReplyTo: null, references: null };

    if (replyTo && db.canAccess(addr, replyTo)) {
      const m = db.getMessage(replyTo);
      const rcpts = db.getRecipients(replyTo);
      const others = all
        ? rcpts.map((r) => r.address).filter((a) => a !== addr && a !== m.from_addr)
        : [];
      draft = {
        to: m.from_addr,
        cc: others.join(', '),
        subject: /^re:/i.test(m.subject ?? '') ? m.subject : `Re: ${m.subject ?? ''}`.trim(),
        text: quote(m),
        inReplyTo: m.message_id,
        references: [m.refs, m.message_id].filter(Boolean).map((r) => `<${r}>`).join(' '),
      };
    }

    return reply.view('compose', { addr, draft, error: null, policy: db.getAcceptPolicy() });
  });

  app.post('/compose', async (req, reply) => {
    const addr = requireAddr(req, reply);
    if (!addr) return reply;

    let fields = {};
    const attachments = [];

    if (req.isMultipart()) {
      // Multipart parts stream straight into the blob store, so an attached file
      // is never held in memory in full.
      for await (const part of req.parts()) {
        if (part.type === 'file') {
          if (!part.filename) {
            await part.toBuffer().catch(() => {});
            continue;
          }
          const { hash, size } = await blobs.put(part.file, { maxSize: config.maxSize });
          if (part.file.truncated) {
            return renderComposeError(reply, addr, fields, `"${part.filename}" exceeds the size limit.`);
          }
          if (size > 0) {
            attachments.push({
              filename: sanitiseUploadName(part.filename),
              contentType: part.mimetype || 'application/octet-stream',
              hash,
              size,
            });
          }
        } else {
          fields[part.fieldname] = part.value;
        }
      }
    } else {
      // A plain form post carries no files, but scripts driving the lab often send
      // one, so it has to work rather than fail as "not multipart".
      fields = req.body ?? {};
    }

    const to = splitAddresses(fields.to);
    const cc = splitAddresses(fields.cc);
    if (!to.length) return renderComposeError(reply, addr, fields, 'At least one recipient is required.');

    const bad = [...to, ...cc].filter((a) => !ADDR_RE.test(a));
    if (bad.length) return renderComposeError(reply, addr, fields, `Not a valid address: ${bad.join(', ')}`);

    // The same policy the SMTP listener enforces, so the UI cannot be used to
    // sidestep the domain rules the admin set.
    // Outbound mail from a local domain is the gateway's to deliver, so the policy
    // about which domains this server hosts does not apply to it.
    const outbound = isLocalSender(relayConfig(db), addr);
    const blocked = outbound ? [] : [...to, ...cc].filter((a) => !db.isDomainAccepted(domainOf(a)));
    if (blocked.length) {
      return renderComposeError(
        reply,
        addr,
        fields,
        `Delivery refused for ${blocked.join(', ')} — the accept policy is set to allowlist and those domains are not on it.`,
      );
    }

    const asHtml = fields.format === 'html';
    const body = fields.text ?? '';
    let summaryMsg;
    try {
      summaryMsg = await delivery.deliverComposed({
        from: addr,
        to,
        cc,
        subject: fields.subject ?? '',
        text: asHtml ? htmlToText(body) : body,
        html: asHtml ? body : null,
        attachments,
        inReplyTo: fields.inReplyTo || null,
        references: fields.references || null,
      }, { sourceIp: req.ip });
    } catch (err) {
      // Outbound mail goes through the same scanner as inbound, so a blocked
      // attachment comes back as an error on the form the draft was typed into
      // rather than as a 500 that loses it.
      if (err instanceof ScanRejected) {
        timeline?.record({
          kind: 'refused',
          sourceIp: req.ip,
          via: 'webmail',
          fromAddr: addr,
          toAddrs: [...to, ...cc].join(', '),
          subject: fields.subject ?? '',
          response: err.message,
        });
        return renderComposeError(
          reply,
          addr,
          fields,
          err.temporary
            ? `${err.message}. The message was not sent; try again once the scanner is back.`
            : `${err.message}. The message was not sent.`,
        );
      }
      throw err;
    }

    return reply.redirect(`/mail/${summaryMsg.id}?sent=1`);
  });

  function renderComposeError(reply, addr, fields, error) {
    return reply.code(400).view('compose', {
      addr,
      draft: {
        to: fields.to ?? '',
        cc: fields.cc ?? '',
        subject: fields.subject ?? '',
        text: fields.text ?? '',
        inReplyTo: fields.inReplyTo ?? null,
        references: fields.references ?? null,
      },
      error,
      policy: db.getAcceptPolicy(),
    });
  }

  function notFound(reply, addr) {
    return reply.code(404).view('error', {
      title: 'Not found',
      message: 'That message does not exist, or is not addressed to this mailbox.',
      addr,
    });
  }
}

function decorate(m, db) {
  return {
    ...m,
    snippet: (m.body_text ?? '').replace(/\s+/g, ' ').trim().slice(0, 140),
    hasHtml: !!m.html_hash,
    imported: m.origin === 'import',
    seen: m.seen === undefined ? 1 : m.seen,
    toLine: db
      .getRecipients(m.id)
      .filter((r) => r.kind !== 'bcc')
      .map((r) => r.address)
      .join(', '),
  };
}

function summary(m) {
  return {
    id: m.id,
    from: m.from_addr,
    fromName: m.from_name,
    subject: m.subject,
    snippet: m.snippet,
    date: m.date_utc,
    seen: m.seen,
    hasAttachments: !!m.has_attachments,
    toLine: m.toLine,
    origin: m.origin,
    imported: m.imported,
  };
}

/** A malformed percent-escape in a cid must not throw and blank the whole message. */
function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function quote(m) {
  const when = new Date(m.date_utc).toLocaleString();
  const body = (m.body_text ?? '').split('\n').map((l) => `> ${l}`).join('\n');
  return `\n\nOn ${when}, ${m.from_addr} wrote:\n${body}\n`;
}

function splitAddresses(value) {
  return String(value ?? '')
    .split(/[,;]/)
    .map((s) => normaliseAddress(s.replace(/^.*<|>.*$/g, '')))
    .filter(Boolean);
}

/**
 * RFC 6266 disposition. The plain filename is stripped to ASCII and quoted, with the
 * real name carried in filename* — so a crafted name cannot inject a header.
 */
function contentDisposition(filename) {
  const ascii = String(filename).replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const encoded = encodeURIComponent(filename).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16));
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}
