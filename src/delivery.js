import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import MailComposer from 'nodemailer/lib/mail-composer';
import { parseMessage, threadKeyFor, htmlToText, checkRfc822, sanitiseUploadName } from './parse.js';
import { normaliseAddress, domainOf, ADDR_RE } from './db.js';
import { MaxSizeExceeded } from './blobstore.js';
import { ScanRejected } from './scan.js';
import {
  relayConfig,
  relayAddress,
  planRoute,
  isLocalSender,
  relayMessage,
  hasBeenRelayed,
  withRelayFootnote,
} from './relay.js';
import { tlsRecord, cleanText } from './tlsinfo.js';

/**
 * The single write path for every message in the system.
 *
 * Both the SMTP listener and the webmail compose form come through here, which is
 * what makes mail sent from the UI indistinguishable from mail that arrived over
 * the wire, and what makes "internal routing" automatic: there is only one store,
 * so delivering is just writing to it.
 */
export class Delivery extends EventEmitter {
  #db;
  #blobs;
  #maxSize;
  #scanner;
  #logger;
  #timeline;

  constructor({ db, blobs, maxSize, scanner = null, logger = console, timeline = null }) {
    super();
    this.#logger = logger;
    // Optional: every stored message becomes an event on the Timeline page.
    this.#timeline = timeline;
    this.#db = db;
    this.#blobs = blobs;
    this.#maxSize = maxSize;
    // Optional ICAP scanner. Sitting here rather than in the SMTP listener is what
    // makes one check cover both directions: everything that arrives and everything
    // the webmail sends comes through this class.
    this.#scanner = scanner;
  }

  /**
   * Store an already-persisted raw message (the SMTP path: the stream has been
   * written to the blob store as it arrived, so only the hash is passed in).
   *
   * `fromGateway` marks a message the upstream gateway sent back after scanning it,
   * which is delivered and never relayed again.
   *
   * @param {{ rawHash: string, size: number, envelopeRecipients?: string[], envelopeFrom?: string|null,
   *           origin?: string, fromGateway?: boolean, sourceIp?: string|null,
   *           tls?: { used: boolean, protocol?: string, cipher?: string }|null }} input
   *
   * `tls` is how the gateway's connection arrived, for mail it sent back. Null or
   * absent means nothing is recorded or logged about it.
   */
  async deliverStored({ rawHash, size, envelopeRecipients = [], envelopeFrom = null, origin = 'smtp', fromGateway = false, sourceIp = null, tls = null }) {
    const raw = await this.#blobs.read(rawHash);
    return this.#persist({ raw, rawHash, size, envelopeRecipients, envelopeFrom, origin, fromGateway, sourceIp, tls });
  }

  /** Store a raw buffer we already hold (tests, imports). */
  async deliverRaw(raw, { envelopeRecipients = [], envelopeFrom = null, origin = 'smtp', fromGateway = false, sourceIp = null, tls = null } = {}) {
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    const { hash, size } = await this.#blobs.put(Readable.from([buf]), { maxSize: this.#maxSize });
    return this.#persist({ raw: buf, rawHash: hash, size, envelopeRecipients, envelopeFrom, origin, fromGateway, sourceIp, tls });
  }

  /**
   * Build and deliver a message composed in the webmail UI. Uses nodemailer's
   * MailComposer so the stored .eml is a genuine RFC822 message rather than
   * something hand-rolled — it opens correctly in any real mail client.
   *
   * @param {{ from: string, to: string[], cc?: string[], subject?: string,
   *           text?: string, html?: string|null, attachments?: Array<{filename:string,contentType:string,hash:string,size:number}>,
   *           inReplyTo?: string|null, references?: string|null }} draft
   */
  async deliverComposed(draft, { sourceIp = null } = {}) {
    const attachments = [];
    for (const a of draft.attachments ?? []) {
      attachments.push({
        filename: a.filename,
        contentType: a.contentType,
        content: await this.#blobs.read(a.hash),
      });
    }

    const text = draft.text ?? (draft.html ? htmlToText(draft.html) : '');
    const mail = new MailComposer({
      from: draft.from,
      to: draft.to,
      cc: draft.cc?.length ? draft.cc : undefined,
      subject: draft.subject || '',
      text,
      html: draft.html || undefined,
      inReplyTo: draft.inReplyTo ? `<${draft.inReplyTo}>` : undefined,
      references: draft.references || undefined,
      attachments,
      date: new Date(),
      // Keep the composer offline: never let it read a local file or fetch a URL.
      disableFileAccess: true,
      disableUrlAccess: true,
    });

    const raw = await new Promise((resolve, reject) => {
      mail.compile().build((err, message) => (err ? reject(err) : resolve(message)));
    });

    return this.deliverRaw(raw, {
      envelopeRecipients: [...(draft.to ?? []), ...(draft.cc ?? [])],
      envelopeFrom: draft.from,
      origin: 'webmail',
      sourceIp,
    });
  }

  /**
   * Put a sample into one mailbox, byte for byte. Nothing is sent, relayed or looked
   * up: this path never reaches planRoute or relayMessage, whatever the relay settings
   * say, and the only network call it can make is ICAP, and only when `scan` is true.
   *
   * The exact input buffer is what is stored: no headers are added, no Received line,
   * no rewriting. Only `mailbox` receives it; the header recipients are kept for
   * display and are not delivered to. A file that is not RFC 822 throws ImportRejected
   * before anything is written.
   *
   * With `scan`, the attachments go to ICAP and the verdict is recorded on the
   * Timeline, but the sample is kept whatever the verdict (or a scanner that is down).
   *
   * @param {Buffer|string} raw
   * @param {{ mailbox: string, keepDate?: boolean, scan?: boolean, unread?: boolean,
   *           sourceName?: string|null, sourceIp?: string|null }} opts
   * @returns {Promise<{ id: number, subject: string, icap: null|{ status: string, detail: string } }>}
   */
  async deliverImported(raw, { mailbox, keepDate = true, scan = false, unread = true, sourceName = null, sourceIp = null } = {}) {
    const address = normaliseAddress(mailbox);
    if (!ADDR_RE.test(address)) throw new ImportRejected('not a valid mailbox address');
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);

    const reason = checkRfc822(buf);
    if (reason) throw new ImportRejected(reason);
    if (buf.length > this.#maxSize) throw new ImportRejected(`larger than the size limit (${this.#maxSize} bytes)`);

    const parsed = await parseMessage(buf);

    let icap = null;
    if (scan && this.#scanner) icap = await this.#icapVerdict(parsed, address);

    let stored;
    try {
      stored = await this.#blobs.put(Readable.from([buf]), { maxSize: this.#maxSize });
    } catch (err) {
      if (err instanceof MaxSizeExceeded) throw new ImportRejected(`larger than the size limit (${this.#maxSize} bytes)`);
      throw err;
    }

    // Header recipients stay for display, delivered to nobody; the chosen mailbox is
    // added as bcc when the headers do not name it, and is the only one that can see it.
    const recipients = mergeRecipients(parsed.recipients, [address]).map((r) => ({ ...r, delivered: r.address === address }));

    const name = sanitiseUploadName(sourceName ?? 'message.eml').replace(/[\x00-\x1f\x7f]/g, '');
    const response = [`Imported from ${name}`, icap ? `ICAP: ${icap.status}${icap.detail ? ` (${icap.detail})` : ''}` : null]
      .filter(Boolean)
      .join(' · ');

    const result = await this.#store({
      parsed,
      rawHash: stored.hash,
      size: stored.size,
      recipients,
      origin: 'import',
      senderCopy: false,
      dateUtc: keepDate ? null : new Date(),
      markSeenFor: unread ? null : address,
      event: { kind: 'imported', sourceIp, via: 'import', response, toAddrs: address },
    });
    return { ...result, icap };
  }

  /**
   * What ICAP made of an imported sample. Never throws: a blocked sample, a scanner
   * that is down and a scanner that is misconfigured are all verdicts to record, not
   * reasons to refuse the sample.
   */
  async #icapVerdict(parsed, mailbox) {
    const clean = (text) => String(text ?? '').replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 200);
    try {
      const out = await this.#scanner.check({
        attachments: parsed.attachments,
        from: parsed.fromAddr,
        recipients: [mailbox],
        origin: 'import',
        subject: parsed.subject,
        // The operator ticked the scan; the sample's own From domain must not be able to
        // switch it off through a per-domain exemption.
        ignoreDomainPolicy: true,
      });
      if (!out.scanned) return { status: 'not scanned', detail: clean(out.reason) };
      if (out.results?.some((r) => r.deliveredUnscanned)) return { status: 'not scanned', detail: 'the scanner could not be reached' };
      return { status: 'clean', detail: '' };
    } catch (err) {
      if (err instanceof ScanRejected) {
        if (err.temporary) return { status: 'scanner unavailable', detail: clean(err.detail || err.message) };
        if (err.threat || /^Rejected by virus scanner/.test(err.message)) {
          return { status: 'infected', detail: clean(err.threat ? `${err.threat} in "${err.filename}"` : `"${err.filename}" was not approved`) };
        }
        return { status: 'scanner misconfigured', detail: clean(err.detail || err.message) };
      }
      return { status: 'scanner unavailable', detail: clean(err?.message) };
    }
  }

  async #persist({ raw, rawHash, size, envelopeRecipients, envelopeFrom = null, origin, fromGateway = false, sourceIp = null, tls = null }) {
    const parsed = await parseMessage(raw);

    // Envelope recipients (RCPT TO) are authoritative for where mail lands — that is
    // how bcc works, and how a message addressed to one header but sent to another
    // still reaches the right mailbox.
    const recipients = mergeRecipients(parsed.recipients, envelopeRecipients);
    const relay = relayConfig(this.#db);
    // MAIL FROM decides where mail is going, as it would for any MTA; the header is
    // the fallback for the webmail, whose envelope sender is the header sender.
    const from = normaliseAddress(envelopeFrom) || parsed.fromAddr;

    // The gateway handing back what it scanned. It was relayed from here once and is
    // not relayed again; it is scanned by the gateway rather than by ICAP; and only
    // the addresses it was sent back for receive it — the sender and anyone in their
    // own domain already have their copy.
    if (relay.enabled && fromGateway) {
      const envelope = new Set(envelopeRecipients.map(normaliseAddress).filter(Boolean));
      if (envelope.size) for (const r of recipients) r.delivered = envelope.has(r.address);
      this.#logger.info?.(`relay: ${relay.host} returned a message from ${from || 'unknown'} for ${[...envelope].join(', ')}${tlsPhrase(tls)}`);
      return this.#store({
        parsed,
        rawHash,
        size,
        recipients,
        origin,
        senderCopy: false,
        relayStatus: 'returned',
        relayTls: tlsRecord(tls),
        relayDetail: `Returned by the upstream gateway after scanning`,
        event: { sourceIp, via: 'gateway', relay: 'returned', response: 'Scanned and returned by the gateway' },
      });
    }

    const route = planRoute(relay, { from, recipients: recipients.map((r) => r.address) });

    // Nothing is written to the index until the scanner has approved the message, so
    // a rejected one never appears in a mailbox. Its raw blob is already on disk —
    // the SMTP path streams it there as it arrives — and is reclaimed by the next
    // pass of blob GC, which keeps only what a row still points at.
    //
    // Scanning happens after parsing because that is where the attachments are, and
    // before the insert because a message that is not approved is not delivered.
    //
    // Mail for the gateway is the gateway's to scan, so only the recipients delivered
    // here are put to ICAP — and with none of them, nothing is.
    if (this.#scanner && route.local.length) {
      await this.#scanner.check({
        attachments: parsed.attachments,
        from: parsed.fromAddr,
        recipients: route.local,
        origin,
        subject: parsed.subject,
      });
    }

    const via = origin === 'webmail' ? 'webmail' : 'smtp';
    if (!route.relay.length) return this.#store({ parsed, rawHash, size, recipients, origin, event: { sourceIp, via } });

    // Which way the message crosses the boundary: out of a local domain, or into one.
    const direction = isLocalSender(relay, from) ? 'outbound' : 'inbound';

    // A message stamped by a Tinpost relay that did not come back from the gateway is
    // going round in a circle: the gateway sent it back from an address that is not
    // listed as its return address. Refused, as any MTA refuses a loop, rather than
    // relayed forever or delivered without the scan it was meant to have.
    if (hasBeenRelayed(parsed.headerLines)) {
      this.#logger.error?.(
        `relay: refused a message from ${from} that has already been relayed once — add the address the gateway sends back from to the gateway return addresses`,
      );
      throw new RelayLoop('Mail loop detected: this message has already been relayed by Tinpost');
    }

    const where = relayAddress(relay);
    // With STARTTLS off, a login sends the password across the network as it is.
    if (relay.auth && relay.tls === 'off') {
      const line = `relay: warning: logging in to ${where} without TLS; the password crosses the network in the clear`;
      (this.#logger.warn ?? this.#logger.info)?.call(this.#logger, line);
    }
    const result = await relayMessage(relay, { from, to: route.relay, raw });
    const accepted = new Set(result.accepted.map(normaliseAddress));

    if (result.ok) {
      // Listed on the sender's copy, but not delivered: their copy is the one the
      // gateway sends back.
      for (const r of recipients) if (accepted.has(r.address)) r.delivered = false;
      if (result.tls?.offered === false) {
        this.#logger.info?.(`relay: gateway ${where} did not offer STARTTLS; sent in the clear`);
      }
      this.#logger.info?.(`relay: sent a message from ${from} to ${where} for ${route.relay.join(', ')}${tlsPhrase(result.tls, relay.auth && relay.tls === 'opportunistic')} (${result.response})`);
      return this.#store({
        parsed,
        rawHash,
        size,
        recipients,
        origin,
        relayStatus: 'relayed',
        relayTls: tlsRecord(result.tls),
        relayDetail: `Handed to ${where} for ${route.relay.join(', ')}: ${result.response}`,
        event: { sourceIp, via, relay: direction, response: result.response },
      });
    }

    // The gateway would not take it, or not for everyone. There is no queue, so the
    // recipients it refused get the message here, unscanned, with the reason in its
    // body; any it did accept still get theirs when it comes back.
    const failed = route.relay.filter((a) => !accepted.has(normaliseAddress(a)));
    for (const r of recipients) if (accepted.has(r.address)) r.delivered = false;
    this.#logger.error?.(
      `relay: could not relay a message from ${from} to ${where} for ${failed.join(', ')} (${result.error}); delivering it locally without scanning`,
    );

    const annotated = await withRelayFootnote(parsed, { where, recipients: failed, error: result.error });
    const stored = await this.#blobs.put(Readable.from([annotated]));
    return this.#store({
      parsed: await parseMessage(annotated),
      rawHash: stored.hash,
      size: stored.size,
      recipients,
      origin,
      relayStatus: 'failed',
      relayDetail: `Could not relay to ${where} for ${failed.join(', ')}: ${result.error}`,
      // Only when it went over TLS, passed every check, and the gateway then refused it.
      relayTls: result.reachedGateway && result.tls?.used === true ? tlsRecord(result.tls) : null,
      event: { sourceIp, via, relay: direction, response: result.error },
    });
  }

  async #store({ parsed, rawHash, size, recipients, origin, senderCopy = true, relayStatus = null, relayDetail = null, relayTls = null, event = {}, dateUtc = null, markSeenFor = null }) {
    let htmlHash = null;
    if (parsed.html) {
      const r = await this.#blobs.put(Readable.from([Buffer.from(parsed.html, 'utf8')]));
      htmlHash = r.hash;
    }

    const storedAttachments = [];
    for (const a of parsed.attachments) {
      const r = await this.#blobs.put(Readable.from([a.content]), { maxSize: this.#maxSize });
      storedAttachments.push({
        filename: a.filename,
        contentType: a.contentType,
        size: r.size,
        hash: r.hash,
        contentId: a.contentId,
        isInline: a.isInline,
      });
    }

    const now = new Date();
    const id = this.#db.insertMessage(
      {
        messageId: parsed.messageId,
        fromAddr: parsed.fromAddr || 'unknown@invalid',
        fromName: parsed.fromName,
        subject: parsed.subject,
        dateUtc: (dateUtc ?? parsed.date ?? now).toISOString(),
        receivedAt: now.toISOString(),
        rawHash,
        // Fall back to a text rendering of the HTML so the plain-text view is never
        // a dead end for HTML-only mail.
        bodyText: parsed.bodyText ?? (parsed.html ? htmlToText(parsed.html) : ''),
        htmlHash,
        inReplyTo: parsed.inReplyTo,
        references: parsed.references,
        threadKey: threadKeyFor(parsed.subject),
        sizeBytes: size,
        origin,
        senderCopy,
        relayStatus,
        relayDetail,
        relayTls,
      },
      recipients,
      storedAttachments,
    );

    if (markSeenFor) this.#db.markSeen(markSeenFor, id);

    // Only the mailboxes that can actually see this row: a recipient still waiting on
    // the gateway is not told about a copy they cannot open.
    const visible = recipients.filter((r) => r.delivered !== false).map((r) => r.address);
    if (senderCopy && parsed.fromAddr) visible.push(parsed.fromAddr);

    const summary = {
      id,
      from: parsed.fromAddr,
      subject: parsed.subject,
      addresses: [...new Set(visible.filter(Boolean))],
      relayStatus,
    };

    // Opened from the timeline as a mailbox that can actually see it: a recipient who
    // has it, or the sender while it is still with the gateway.
    const holder = recipients.find((r) => r.delivered !== false)?.address;
    this.#timeline?.record({
      kind: event.kind ?? { relayed: 'relayed', failed: 'failed', returned: 'returned' }[relayStatus] ?? 'delivered',
      sourceIp: event.sourceIp,
      via: event.via,
      fromAddr: parsed.fromAddr || null,
      // An import lists only the mailbox it went into; the header recipients did not receive it.
      toAddrs: event.toAddrs ?? recipients.map((r) => r.address).join(', '),
      subject: parsed.subject,
      messageId: id,
      openAs: relayStatus === 'relayed' || !holder ? parsed.fromAddr : holder,
      relay: event.relay ?? null,
      response: event.response ?? null,
    });

    // Drives the live inbox: the web layer forwards these over SSE to whoever is
    // looking at one of the affected mailboxes.
    this.emit('message', summary);
    return summary;
  }
}

/** A file offered for import that cannot be stored as a message; `message` says why. */
export class ImportRejected extends Error {
  constructor(message) {
    super(message);
    this.name = 'ImportRejected';
  }
}

/** The log-line wording for how a connection travelled; nothing at all when it is not known. */
function tlsPhrase(tls, passwordSent = false) {
  if (!tls) return '';
  if (!tls.used) {
    return passwordSent
      ? ' in the clear (STARTTLS If offered; the gateway did not offer STARTTLS, so the password was sent unencrypted)'
      : ' in the clear';
  }
  return ` over ${cleanText(tls.protocol)} (${cleanText(tls.cipher)})`;
}

/** Refused because the message has already been through a Tinpost relay once. */
export class RelayLoop extends Error {
  constructor(message) {
    super(message);
    this.name = 'RelayLoop';
  }
}

/**
 * Header recipients plus envelope recipients, de-duplicated. Envelope-only
 * addresses are recorded as bcc, which is exactly what they are.
 */
function mergeRecipients(headerRecipients, envelopeRecipients) {
  const out = [];
  const seen = new Set();
  for (const r of headerRecipients) {
    const address = normaliseAddress(r.address);
    if (!address || seen.has(address)) continue;
    seen.add(address);
    out.push({ address, name: r.name, kind: r.kind });
  }
  for (const raw of envelopeRecipients) {
    const address = normaliseAddress(raw);
    if (!address || seen.has(address)) continue;
    seen.add(address);
    out.push({ address, name: null, kind: 'bcc' });
  }
  return out;
}

export { domainOf };
