import { format } from 'node:util';
import { SMTPServer } from 'smtp-server';
import { MaxSizeExceeded } from './blobstore.js';
import { ScanRejected } from './scan.js';
import { RelayLoop } from './delivery.js';
import { relayConfig, isFromGateway, isLocalSender } from './relay.js';
import { domainOf } from './db.js';
import { readAllEffective } from './settings.js';
import { loadServerTls } from './tlsinfo.js';

/**
 * The SMTP side of the lab: accepts anonymous submission on a high port and hands
 * every accepted message to the shared delivery path.
 *
 * Lab senders never see STARTTLS — they are scripts and test harnesses on loopback,
 * and a certificate they would all have to trust only gets in the way. The one
 * exception is the upstream gateway: when the operator turns on "Accept STARTTLS from
 * the gateway" and names a certificate and key, the gateway's return addresses (and
 * only those) are offered STARTTLS. The listener binds 127.0.0.1 unless explicitly
 * told otherwise.
 *
 * AUTH is a different matter. Nothing here is protected by it and nothing ever will
 * be, but a sender that finds no AUTH advertised may simply hang up rather than
 * deliver, and then the lab cannot receive the mail it exists to receive. So the
 * server offers it and accepts anything at all: any username, any password, any
 * token. It is theatre, performed so that a client which insists on the ritual can
 * complete it. Authentication stays optional throughout, so a sender that skips it
 * is treated exactly as before.
 */
export function createSmtpServer({ db, blobs, delivery, config, logger = console, timeline = null }) {
  const limits = () => readAllEffective(db);

  /**
   * Put a refusal on the timeline. A message that was turned away never becomes a
   * stored message, so without this the Timeline page could not show it at all.
   */
  const recordRefusal = (session, code, text, to = null) => {
    timeline?.record({
      kind: 'refused',
      sourceIp: session?.remoteAddress,
      via: session?.mbFromGateway ? 'gateway' : 'smtp',
      fromAddr: session?.envelope?.mailFrom?.address || session?.mbMailFrom || null,
      toAddrs: to ?? (session?.envelope?.rcptTo ?? []).map((r) => r.address).join(', '),
      response: `${code} ${text}`,
    });
  };

  // Whether the line-by-line conversation is being recorded. Read once per
  // connection rather than per line, which is both cheap and coherent: a session
  // is transcribed in full or not at all, never half of one.
  const transcript = { on: protocolLoggingOn(db) };

  // What the listener last had loaded for inbound STARTTLS, so a changed certificate
  // is applied once and an unusable one is reported once rather than per connection.
  const starttls = { identity: null, offerable: false };

  /**
   * Whether STARTTLS can be offered to the gateway right now. The certificate and key
   * are read here, at connection time (the loader caches by file stamp), and handed
   * to the listener only when they have changed.
   */
  const starttlsOffered = (values) => {
    if (!values.smtp_starttls) return false;
    const loaded = loadServerTls(values.smtp_tls_cert, values.smtp_tls_key);
    if (loaded !== starttls.identity) {
      starttls.identity = loaded;
      starttls.offerable = false;
      if (loaded.ok) {
        try {
          server.updateSecureContext({ key: loaded.key, cert: loaded.cert });
          starttls.offerable = true;
        } catch (err) {
          logger.info?.(`relay: not offering STARTTLS to the gateway: the certificate could not be applied (${err.message})`);
        }
      } else {
        logger.info?.(`relay: not offering STARTTLS to the gateway: ${loaded.reason}`);
      }
    }
    return starttls.offerable;
  };

  const server = new SMTPServer({
    // Never required, only offered. Every mechanism the library implements is listed,
    // because the whole point is to meet a client wherever it happens to be.
    authOptional: true,
    authMethods: ['PLAIN', 'LOGIN', 'CRAM-MD5', 'XOAUTH2'],
    // Without this the library would demand STARTTLS before AUTH — on a lab server
    // that deliberately has no TLS, that is a door with no handle.
    allowInsecureAuth: true,
    // Whether AUTH is actually offered is settled per connection in applyLimits().
    disabledCommands: ['AUTH', 'STARTTLS'],
    // Lab senders often have no resolvable reverse DNS; looking it up only adds latency.
    disableReverseLookup: true,
    // smtp-server writes the protocol itself — every C: and S: line, connection
    // open and close, and its own errors. That is the raw SMTP log an operator
    // actually wants, so it is captured rather than discarded, but only into the
    // in-memory buffer: printing it would bury the one-line summaries below.
    logger: protocolLogger(logger, transcript),

    onConnect(session, callback) {
      // smtp-server reads name, banner, size, maxClients and socketTimeout from this
      // object on every connection, so applying the admin's settings here makes them
      // take effect immediately rather than at the next restart.
      const values = limits();
      applyLimits(server, values);
      transcript.on = protocolLoggingOn(db);

      // A connection is worth a line of its own. "Did the sender reach me at all?"
      // is the first question asked of a lab mail server, and until now only a
      // delivered or refused message answered it — a client that connected and then
      // failed to send anything left no trace whatsoever unless the full transcript
      // was switched on.
      logger.info?.(`smtp: connection from ${session.remoteAddress || 'unknown'}`);

      // Settled once per connection: mail from the upstream gateway is its scanned
      // output coming back, and is delivered rather than relayed again.
      isFromGateway(relayConfig(db), session.remoteAddress)
        .then((yes) => {
          session.mbFromGateway = yes;
          if (yes) logger.info?.(`smtp: ${session.remoteAddress} is the upstream gateway; its mail is delivered, not relayed`);
          if (yes && values.smtp_starttls) {
            // Its own guard: a failure here must never turn a real gateway into a
            // non-gateway, whose mail would be relayed again.
            try {
              // Recorded so the message can say whether it arrived in the clear.
              session.mbStarttlsOn = true;
              if (starttlsOffered(values)) allowStarttls(connectionFor(server, session));
            } catch (err) {
              logger.error?.(`relay: not offering STARTTLS to the gateway: ${err.message}`);
            }
          }
        })
        .catch(() => {
          session.mbFromGateway = false;
        })
        .finally(() => callback());
    },

    /**
     * Accept every credential, and say in the log what was offered.
     *
     * The username is worth recording: a sender that authenticates as one identity
     * and then puts something else in MAIL FROM is a common misconfiguration, and
     * this is the only place the two can be compared.
     */
    onAuth(auth, session, callback) {
      const who = auth.username || (auth.accessToken ? '(token)' : '(none)');
      logger.info?.(`smtp: authenticated ${who} via ${auth.method} (any credential is accepted)`);
      return callback(null, { user: auth.username || 'anonymous' });
    },

    onMailFrom(address, session, callback) {
      session.mbRecipientCount = 0;
      session.mbMailFrom = address.address;
      return callback();
    },

    onRcptTo(address, session, callback) {
      const { smtp_max_recipients: maxRecipients } = limits();
      session.mbRecipientCount = (session.mbRecipientCount ?? 0) + 1;

      // One message must not be able to fan out to thousands of mailbox rows.
      if (session.mbRecipientCount > maxRecipients) {
        const err = new Error(`Too many recipients (limit is ${maxRecipients})`);
        err.responseCode = 452;
        logger.info?.(`smtp: refused recipient ${address.address} (over the ${maxRecipients} limit)`);
        recordRefusal(session, 452, err.message, address.address);
        session.mbOutcomeLogged = true;
        return callback(err);
      }

      const domain = domainOf(address.address);
      if (db.isDomainAccepted(domain)) return callback();

      // Mail on its way out, or coming back from the gateway, is addressed to domains
      // that are not ours to host — that is the point of it — so the accept policy,
      // which is about what this server hosts, does not apply to it.
      const relay = relayConfig(db);
      if (session.mbFromGateway || isLocalSender(relay, session.mbMailFrom)) return callback();

      // Same refusal a real MTA gives for a domain it does not handle, so clients
      // under test see a realistic failure rather than a silent drop.
      const err = new Error(`Relay denied for ${domain || 'missing domain'}`);
      err.responseCode = 550;
      logger.info?.(`smtp: rejected ${address.address} (policy=allowlist)`);
      recordRefusal(session, 550, err.message, address.address);
      session.mbOutcomeLogged = true;
      return callback(err);
    },

    onData(stream, session, callback) {
      const maxSize = limits().smtp_max_size;
      let refused = false;

      /**
       * Stop an oversized transfer instead of reading it to the end.
       *
       * The library advertises `size` and checks a declared `MAIL FROM SIZE=`, but it
       * does not enforce the transfer itself, and it only emits the handler's own
       * response once it has seen the terminating dot. Waiting for that would mean
       * reading every byte of a message we have already refused, so the refusal is
       * written to the socket directly and the connection is then closed: the client
       * still gets a proper `552`, and we stop reading.
       */
      const refuseOversize = () => {
        if (refused || session.mbAborted) return;
        refused = true;
        session.mbAborted = true;

        // Destroy with an error rather than unpiping: a clean end would let the blob
        // store commit the truncated message as a file nothing references, which is
        // the very disk leak this limit exists to prevent. The error makes the store
        // discard its partial write instead.
        stream.destroy(new MaxSizeExceeded(maxSize));

        logger.info?.(
          `smtp: cut off an oversized message from ${session.envelope?.mailFrom?.address ?? 'unknown'}`,
        );
        recordRefusal(session, 552, 'Message exceeds the configured size limit');
        session.mbOutcomeLogged = true;

        const connection = connectionFor(server, session);
        if (connection) {
          connection.send(552, 'Message exceeds the configured size limit');
          connection.close();
        }
      };

      // `sizeExceeded` updates during the transfer, so this can fire well before the
      // blob store reaches its own limit.
      stream.on('data', () => {
        if (stream.sizeExceeded) refuseOversize();
      });

      // The incoming stream goes straight to disk while being hashed, so a large
      // attachment never has to fit in memory.
      blobs
        .put(stream, { maxSize })
        .then(async ({ hash, size }) => {
          if (refused || session.mbAborted) return;
          if (stream.sizeExceeded) return refuseOversize();

          const summary = await delivery.deliverStored({
            rawHash: hash,
            size,
            envelopeRecipients: session.envelope.rcptTo.map((r) => r.address),
            envelopeFrom: session.envelope.mailFrom?.address || null,
            origin: 'smtp',
            fromGateway: !!session.mbFromGateway,
            sourceIp: session.remoteAddress,
            tls: tlsFacts(session),
          });
          logger.info?.(
            `smtp: accepted #${summary.id} from ${summary.from} -> ${summary.addresses.join(', ')}`,
          );
          session.mbOutcomeLogged = true;
          callback(null, `Message queued as ${summary.id}`);
        })
        .catch((err) => {
          if (refused || session.mbAborted) return;
          // The blob store hit the same ceiling from its side.
          if (err instanceof MaxSizeExceeded) return refuseOversize();

          // The ICAP scanner did not approve it. A virus is a permanent refusal, so
          // the sender is told 550 and does not retry; a scanner that could not be
          // reached is 451, which is a real MTA's "come back later" and is exactly
          // what an unscanned message deserves.
          if (err instanceof ScanRejected) {
            const e = new Error(err.message);
            e.responseCode = err.temporary ? 451 : 550;
            logger.info?.(
              `smtp: refused a message from ${session.envelope?.mailFrom?.address ?? 'unknown'} (${err.message})`,
            );
            recordRefusal(session, e.responseCode, err.message);
            session.mbOutcomeLogged = true;
            return callback(e);
          }

          if (err instanceof RelayLoop) {
            const e = new Error(err.message);
            e.responseCode = 554;
            recordRefusal(session, 554, err.message);
            session.mbOutcomeLogged = true;
            return callback(e);
          }

          logger.error?.(`smtp: delivery failed: ${err.stack || err.message}`);
          recordRefusal(session, 451, 'Local error processing message');
          session.mbOutcomeLogged = true;
          const e = new Error('Local error processing message');
          e.responseCode = 451;
          callback(e);
        });
    },

    /**
     * Say so when a connection came and went with nothing to show for it.
     *
     * A session that delivered or was refused has already written its own line, so
     * this stays quiet for those and speaks only for the case that used to be
     * invisible: something connected, spoke or did not, and left. That is what a
     * misconfigured sender looks like from this side.
     */
    onClose(session) {
      if (session?.mbOutcomeLogged) return;
      logger.info?.(
        `smtp: connection from ${session?.remoteAddress || 'unknown'} closed without sending a message`,
      );
      timeline?.record({
        kind: 'connection',
        sourceIp: session?.remoteAddress,
        via: session?.mbFromGateway ? 'gateway' : 'smtp',
        response: 'Connected and closed without sending a message',
      });
    },
  });

  // Apply once up front so the very first greeting already carries the right name.
  applyLimits(server, limits());

  server.on('error', (err) => logger.error?.(`smtp: ${err.message}`));

  return {
    server,
    /** Push the current admin settings onto the live listener. */
    refresh() {
      applyLimits(server, limits());
      transcript.on = protocolLoggingOn(db);
    },
    listen() {
      return new Promise((resolve, reject) => {
        server.listen(config.smtpPort, config.host, (err) => (err ? reject(err) : resolve()));
        server.once('error', reject);
      });
    },
    address() {
      return server.server.address();
    },
    close() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

/** The stored flag behind the Logs page's transcript switch. Off unless turned on. */
export function protocolLoggingOn(db) {
  return db.getSetting('log_smtp_protocol') === '1';
}

/**
 * Hand smtp-server a logger of the shape it expects — `level(meta, format, ...args)`,
 * the bunyan-ish interface nodemailer's shared helper calls — and turn each call into
 * one recorded line.
 *
 * Every severity the library uses is declared. Leaving one out would not silence it:
 * the helper falls back to whichever method it can find, so an undeclared `error`
 * would quietly arrive as something else.
 */
function protocolLogger(logger, transcript) {
  // Nothing to record into, so let the library skip the work entirely.
  if (typeof logger?.debug !== 'function') return false;

  const write = (meta, message, args) => {
    if (!transcript.on) return;
    // The connection id groups a session's lines together, which is the only way to
    // read a transcript when several senders overlap.
    const cid = meta?.cid ? `[${meta.cid}] ` : '';
    logger.debug(`smtp: ${cid}${format(message, ...args)}`);
  };

  return {
    trace: (meta, message, ...args) => write(meta, message, args),
    debug: (meta, message, ...args) => write(meta, message, args),
    info: (meta, message, ...args) => write(meta, message, args),
    warn: (meta, message, ...args) => write(meta, message, args),
    error: (meta, message, ...args) => write(meta, message, args),
    fatal: (meta, message, ...args) => write(meta, message, args),
  };
}

/**
 * Make STARTTLS available on this one connection. smtp-server decides both whether to
 * advertise STARTTLS and whether to accept the command by asking the connection's
 * `_isSupported`, and STARTTLS stays in the server-wide disabled list for everyone
 * else, so the answer is changed on this instance alone. Nothing here touches the
 * prototype or the shared list. With no connection to change, STARTTLS is not offered.
 */
function allowStarttls(connection) {
  if (!connection || typeof connection._isSupported !== 'function') return;
  const original = connection._isSupported;
  connection._isSupported = function (command) {
    if (String(command || '').trim().toUpperCase() === 'STARTTLS') return typeof this.handler_STARTTLS === 'function';
    return original.call(this, command);
  };
}

/**
 * The session object the handlers receive carries no reference back to its
 * connection, so it is matched by id against the set the server keeps. `send` and
 * `close` are the connection's own public methods for exactly this.
 */
function connectionFor(server, session) {
  for (const connection of server.connections) {
    if (connection.id === session.id) return connection;
  }
  return null;
}

/**
 * How a gateway connection arrived, for the message it carries. Nothing is recorded
 * unless the operator turned inbound STARTTLS on, and then only for the gateway.
 */
function tlsFacts(session) {
  if (!session.mbFromGateway || !session.mbStarttlsOn) return undefined;
  const info = session.secure ? session.tlsOptions : null;
  if (!info) return { used: false };
  return { used: true, protocol: info.version, cipher: info.standardName || info.name };
}

function applyLimits(server, values) {
  // AUTH is advertised by leaving it out of the disabled list. The library consults
  // that array on every command and when building the EHLO reply, so this settles
  // itself on the next connection with no restart.
  server.options.disabledCommands = values.smtp_auth ? ['STARTTLS'] : ['AUTH', 'STARTTLS'];
  server.options.size = values.smtp_max_size;
  server.options.maxClients = values.smtp_max_clients;
  server.options.socketTimeout = values.smtp_socket_timeout;
  server.options.name = values.smtp_name;
  server.options.banner = values.smtp_banner;
}
