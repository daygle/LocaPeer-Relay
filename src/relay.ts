import { EventEmitter } from 'events';
import http, { IncomingMessage } from 'http';
import type { Socket } from 'net';
import { Duplex } from 'stream';
import { WebSocketServer, WebSocket } from 'ws';
import { randomBytes, randomUUID } from 'crypto';
import { saveEvent, SaveResult, iterateEventPages, StoredEvent, backfillEventSizes, backfillEventExpirations, isExpirationBackfillDone, markExpirationBackfillDone, isSizeBackfillDone, markSizeBackfillDone, DELETION_KIND, MAX_QUERY_LIMIT, acquireConnectionLease, renewConnectionLease, releaseConnectionLease, tryAcquireIpRate, pruneIpState, tryAcquireAuthorWrite, pruneAuthorWrites, pruneOldEventsBatch, pruneExpiredEventsBatch, checkpointWal, reclaimFreePages, initProcessStats, recordProcessStats, LeaseAcquireResult } from './db';
import { validateEvent, verifyEventId, verifySignature, serializeEvent, expirationOf, isHex64 } from './verify';
import { isTagFilterKey } from './filter';
import { getClientIp } from './clientip';
import { strike, isBanned, STRIKE } from './bans';
import { NostrEvent, Filter, HistoryCursor, Subscription } from './types';
import { parseRelayUrl, settings } from './settings';
import { clientAddressForLog, log, error } from './log';

// Largest WebSocket frame accepted; also the ceiling for MAX_EVENT_SIZE.
const WS_MAX_PAYLOAD = 1024 * 1024;

// Allowance for client clock skew. An event dated further ahead would sort
// above every real event in an ordered query and would outlive retention,
// which only prunes timestamps in the past.
const MAX_FUTURE_SKEW_SECONDS = 15 * 60;

// Lower bound for the consecutive rate-limit violations that close a
// connection. The effective ceiling also covers a full burst: LocaPeer re-sends
// its whole outbox when a socket opens, and a client that was offline with a
// long queue must be throttled (its events are retried on "rate-limited:" OKs)
// rather than disconnected and eventually auto-banned as a flooder.
const RATE_LIMIT_MAX_VIOLATIONS = 10;

// Outbound flow control for REQ result sets. A LocaPeer catch-up can ask for
// 1000 events whose bodies are up to ~430 KB each (inline images and files), so
// the result set can reach ~430 MB. Without a guard, a client that stops
// reading makes ws queue every frame in the relay's heap. Stop writing once
// this much is queued in the send buffer and resume when it drains.
const SEND_HIGH_WATER_BYTES = 1024 * 1024;
const SEND_LOW_WATER_BYTES = 256 * 1024;
const SEND_DRAIN_POLL_MS = 25;
// How many bytes of stored events a connection is sent before the client has to
// answer a ping. A flushed frame has only reached a socket buffer: the kernel
// and any proxy in front can hold megabytes more, and a keepalive ping waits
// behind all of it. On a slow link that wait outlasts the ping interval, and a
// client that is still reading gets dropped. Waiting for the pong bounds the
// unread bytes wherever they queue. Costs one round trip per this many bytes.
const STREAM_ACK_BYTES = 256 * 1024;
// A ping is answered only once everything sent before it has been read, and one
// large event can take a very slow link longer than the ping interval. So the
// keepalive allows the time those bytes need at this rate, up to a limit, before
// it takes silence to mean the client is gone.
const KEEPALIVE_MIN_BYTES_PER_SECOND = 2 * 1024;
const KEEPALIVE_MAX_PATIENCE_MS = 10 * 60 * 1000;
// Nor can a client answer in the middle of a message it is sending. One that
// sent at least this much since the last round gets more time, up to the same
// limit.
const KEEPALIVE_MIN_UPLOAD_BYTES = 1024;
// Last-resort cap for frames outside a REQ stream (broadcast, notices): a
// connection queued past this is a dead reader, not a slow one.
const SEND_BUFFER_HARD_LIMIT_BYTES = 32 * 1024 * 1024;

// Bytes one connection may be holding in fetched-but-unsent pages across all
// of its subscriptions. A single stream may buffer a full page; a connection
// with several streams waiting on a paused client splits this budget between
// them, so 20 paused subscriptions cannot each retain 50 large events. The
// budget is in bytes rather than rows because a row of a LocaPeer DM can be
// 512 KB, which would make a row budget of 50 hold ~25 MB per connection.
const REQ_RETAINED_BYTES_PER_CONNECTION = 2 * 1024 * 1024;

// Serialized size of the filters one connection may keep registered across all
// of its subscriptions. Filters stay in memory for a subscription's lifetime,
// so without a bound 20 subscriptions of ~1 MB filters each would let a single
// address hold hundreds of MB. LocaPeer's own subscriptions take a few KB.
const SUB_FILTER_BYTES_PER_CONNECTION = 256 * 1024;

// Distinct #tag keys one filter may use. Real clients use one or two.
const MAX_TAG_FILTER_KEYS = 16;

// Connection leases: a row per accepted connection with an expiry, renewed
// periodically. Expired rows (crashed processes) are purged on the next
// acquire, so a hard-killed relay eventually frees its slots.
const CONN_LEASE_TTL_MS = 60_000;
const CONN_LEASE_HEARTBEAT_MS = 20_000;

// How often to prune idle per-IP rate state from the database.
const IP_STATE_PRUNE_INTERVAL_MS = 60_000;
// Longer than the largest allowed AUTHOR_EVENT_WINDOW_SECONDS (one day), so a
// prune can never drop the window a quota is currently counting into.
const AUTHOR_WRITES_IDLE_SECONDS = 90_000;
const IP_STATE_IDLE_MS = 5 * 60_000;

// How often to check for old events to prune (retention policy).
const RETENTION_CHECK_INTERVAL_MS = 60 * 60_000; // check hourly
let lastRetentionCheck = 0;
// Events deleted per retention batch; the relay serves traffic between batches.
const RETENTION_BATCH_SIZE = 500;
let retentionRunning = false;

// Space from pruned events is returned to the filesystem by incremental
// auto-vacuum: a bounded number of pages per statement, with control handed
// back to the event loop between batches, instead of one long blocking VACUUM.
const MAINTENANCE_INTERVAL_MS = 60 * 60_000; // check hourly
const VACUUM_PAGES_PER_BATCH = 1000;
const VACUUM_PAGES_PER_RUN = 50_000; // ~200 MB per run at 4 KiB pages
let lastMaintenanceCheck = 0;
let maintenanceRunning = false;

// Stored event sizes for rows written before the size table existed are filled
// in after startup, in batches, so an upgraded database serves traffic while the
// backlog is converted.
const SIZE_BACKFILL_BATCH = 500;
let sizeBackfillRunning = false;

// Identifies this process in the shared stats table and how often it publishes
// its live buffer totals for the admin panel and /metrics.
export const PROCESS_ID = randomUUID();
const PROCESS_STATS_INTERVAL_MS = 1000;

// Events stored before NIP-40 support are scanned in rowid batches to record
// their expiration timestamps.
const EXPIRATION_BACKFILL_BATCH = 200;
let expirationBackfillRunning = false;

function runSizeBackfill(): void {
  if (sizeBackfillRunning) return;
  // The scan reads every stored event, so the database records that it has
  // completed; only a database upgraded from before the size table scans at all.
  if (isSizeBackfillDone()) return;
  sizeBackfillRunning = true;
  let total = 0;
  let completed = false;
  const step = (): void => {
    try {
      const updated = backfillEventSizes(SIZE_BACKFILL_BATCH);
      total += updated;
      if (updated === SIZE_BACKFILL_BATCH) {
        setImmediate(step);
        return;
      }
      completed = true;
      if (total > 0) log(`[migrate] recorded sizes for ${total} existing events`);
    } catch (err) {
      // No marker: the next start retries the scan.
      error('[!] event size backfill error:', err);
    }
    sizeBackfillRunning = false;
    if (completed) {
      try {
        markSizeBackfillDone();
      } catch (err) {
        error('[!] could not record the size backfill:', err);
      }
    }
  };
  setImmediate(step);
}

function runExpirationBackfill(): void {
  if (expirationBackfillRunning) return;
  // The scan reads every stored event, so the database records that it has
  // completed; only a database upgraded from before NIP-40 scans at all.
  if (isExpirationBackfillDone()) {
    runMaintenance();
    return;
  }
  expirationBackfillRunning = true;
  let cursor = 0;
  let total = 0;
  let completed = false;
  const step = (): void => {
    try {
      const result = backfillEventExpirations(cursor, EXPIRATION_BACKFILL_BATCH);
      cursor = result.lastRowid;
      total += result.processed;
      if (result.processed === EXPIRATION_BACKFILL_BATCH) {
        setImmediate(step);
        return;
      }
      completed = true;
      if (total > 0) log(`[migrate] recorded expirations for ${total} existing events`);
    } catch (err) {
      // No marker: the next start retries the scan.
      error('[!] event expiration backfill error:', err);
    }
    expirationBackfillRunning = false;
    if (completed) {
      try {
        markExpirationBackfillDone();
      } catch (err) {
        error('[!] could not record the expiration backfill:', err);
      }
    }
    // Now that every stored expiration is known, prune the expired ones and
    // reclaim the pages they held before the relay settles into its hourly
    // maintenance.
    runMaintenance();
  };
  setImmediate(step);
}

// Delete events older than `days` in batches, yielding to the event loop
// between them so clients and the admin panel stay responsive however large
// the backlog is.
function runRetention(days: number): void {
  if (retentionRunning) return;
  retentionRunning = true;
  const cutoff = Math.floor(Date.now() / 1000) - days * 86400;
  let total = 0;
  const step = (): void => {
    try {
      const deleted = pruneOldEventsBatch(cutoff, RETENTION_BATCH_SIZE);
      total += deleted;
      if (deleted === RETENTION_BATCH_SIZE) {
        setImmediate(step);
        return;
      }
      if (total > 0) {
        log(`[retention] pruned ${total} events older than ${days}d`);
        relayEvents.emit('stats');
        // Hand the freed space back to the filesystem now rather than waiting
        // for the hourly maintenance pass.
        runMaintenance();
      }
    } catch (err) {
      error('[!] retention prune error:', err);
    }
    retentionRunning = false;
  };
  step();
}

// Delete expired events, checkpoint the WAL and reclaim free pages. Runs after
// a retention prune, after the expiration backfill and hourly; each batch is
// one short statement, so the relay keeps serving traffic between batches.
function runMaintenance(): void {
  if (maintenanceRunning) return;
  maintenanceRunning = true;
  const now = Math.floor(Date.now() / 1000);
  let pruned = 0;
  let reclaimed = 0;

  try {
    pruneAuthorWrites(now - AUTHOR_WRITES_IDLE_SECONDS);
  } catch (err) {
    error('[!] author quota prune error:', err);
  }

  const finish = (): void => {
    // Fold the WAL (including the pages just freed) back into the file.
    try {
      checkpointWal();
    } catch (err) {
      error('[!] wal checkpoint error:', err);
    }
    if (pruned > 0) {
      log(`[maintenance] pruned ${pruned} expired events`);
      relayEvents.emit('stats');
    }
    if (reclaimed > 0) {
      log(`[maintenance] reclaimed ${reclaimed} free pages`);
      relayEvents.emit('stats');
    }
    maintenanceRunning = false;
  };

  const reclaimStep = (): void => {
    let more = false;
    try {
      const result = reclaimFreePages(VACUUM_PAGES_PER_BATCH);
      reclaimed += result.reclaimedPages;
      more = result.reclaimedPages > 0
        && result.remainingPages > 0
        && reclaimed < VACUUM_PAGES_PER_RUN;
    } catch (err) {
      error('[!] database maintenance error:', err);
    }
    if (more) {
      setImmediate(reclaimStep);
      return;
    }
    finish();
  };

  const pruneStep = (): void => {
    try {
      const deleted = pruneExpiredEventsBatch(now, RETENTION_BATCH_SIZE);
      pruned += deleted;
      if (deleted === RETENTION_BATCH_SIZE) {
        setImmediate(pruneStep);
        return;
      }
    } catch (err) {
      error('[!] expired event prune error:', err);
    }
    reclaimStep();
  };

  setImmediate(pruneStep);
}

interface Client {
  ws: WebSocket;
  // The TCP socket under ws: its bytesWritten counts everything sent or queued.
  socket: Socket;
  subs: Map<string, Subscription>;
  // Streams currently delivering a stored result set on this connection, and
  // the bytes they hold in fetched-but-unsent pages (bounded by
  // REQ_RETAINED_BYTES_PER_CONNECTION).
  streams: number;
  retainedBytes: number;
  // Resolves when the stream now writing a stored event is done with it (see
  // takeSendTurn).
  sendTurn: Promise<void>;
  // Stored-event bytes sent since the last ping that asked for an answer, and
  // whether that ping was answered (false: the connection closed first). The
  // next stored event waits for it.
  unackedBytes: number;
  acked: Promise<boolean>;
  // Pings are numbered, and a pong echoes the number (RFC 6455).
  pingSeq: number;
  pongSeq: number;
  // Pings not answered yet with the socket's bytesWritten at each, and that
  // count for the last one that was: the difference is what a client may still
  // have to read before it can answer.
  pendingPings: Array<{ seq: number; bytes: number }>;
  readBytes: number;
  // When the keepalive sent its last ping, and when it may give up on it.
  pingedAt: number;
  patientUntil: number;
  // The socket's bytesRead at the last keepalive round.
  receivedBytes: number;
  // Serialized size of the filters held in subs (see SUB_FILTER_BYTES_PER_CONNECTION).
  filterBytes: number;
  ip: string;
  tokens: number;
  lastRefill: number;
  violations: number;
  // False between a ping and the client's pong; the keepalive loop terminates
  // clients that fail to answer.
  alive: boolean;
  // Set once the connection was closed for flooding, so frames still in
  // flight don't add more strikes for the same offence.
  floodClosed: boolean;
  // The Host header of the WebSocket upgrade: what a NIP-42 proof must name
  // when no canonical relay URL is configured.
  host?: string;
  challenge?: string;
  // Keys this connection proved (NIP-42), and the relay identity they were
  // proved for (see authScope). A change of that identity voids them.
  auth?: { url: string; keys: Set<string> };
}

const AUTH_EVENT_KIND = 22242;
const AUTH_CLOCK_SKEW_SECONDS = 10 * 60;
// A connection may prove several keys (NIP-42), but outside private mode any key
// may, so the set is bounded to keep per-connection state small.
const MAX_AUTH_KEYS_PER_CONNECTION = 16;
// NIP-59 gift wraps, stored (1059) and ephemeral (21059). Their author is a key
// made for that one event, so they are rate-limited by sender address and
// recipient instead, and served only to their recipient.
const GIFT_WRAP_KINDS: ReadonlySet<number> = new Set([1059, 21059]);
let cachedAllowedKeys = '';
let allowedKeys = new Set<string>();

function isPrivateRelay(): boolean {
  return settings.getInt('PRIVATE_RELAY_ENABLED') === 1;
}

function allowedRelayKeys(): Set<string> {
  const keys = settings.getString('PRIVATE_RELAY_PUBKEYS');
  if (keys !== cachedAllowedKeys) {
    allowedKeys = new Set(keys.split(', ').filter(Boolean));
    cachedAllowedKeys = keys;
  }
  return allowedKeys;
}

function giftWrapReadAuth(): boolean {
  return settings.getInt('GIFT_WRAP_READ_AUTH') === 1;
}

// Whether this relay accepts NIP-42 proofs at all.
function acceptsAuth(): boolean {
  return isPrivateRelay() || giftWrapReadAuth();
}

// The relay identity a NIP-42 proof must name: the canonical URL when one is
// configured (always, in private mode), else the Host this client connected to.
// The Host fallback lets gift-wrap reads work with no setup, but a client sets
// its own Host header, so only the canonical URL stops a proof made for another
// relay from being replayed here.
function authScope(client: Client): string | undefined {
  const url = settings.getString('PRIVATE_RELAY_URL');
  if (url || isPrivateRelay()) return url || undefined;
  return client.host ? `host:${client.host}` : undefined;
}

function proofNamesThisRelay(client: Client, scope: string, value: string): boolean {
  const named = parseRelayUrl(value);
  if (!named) return false;
  if (!scope.startsWith('host:')) return named === scope;
  try {
    const url = new URL(named);
    return url.host === new URL(`${url.protocol}//${client.host}`).host;
  } catch {
    return false;
  }
}

// The keys this connection proved for the relay's current identity.
function authedKeys(client: Client): Set<string> | undefined {
  if (!client.auth || client.auth.url !== authScope(client)) return undefined;
  return client.auth.keys;
}

function privateRelayAllows(client: Client): boolean {
  if (!isPrivateRelay()) return true;
  const keys = authedKeys(client);
  if (!keys) return false;
  const allowed = allowedRelayKeys();
  for (const key of keys) {
    if (allowed.has(key)) return true;
  }
  return false;
}

// Whether [client] may receive [event]: a gift wrap goes only to a connection
// that proved the key it is addressed to (NIP-17 asks relays to do this), so a
// stranger cannot collect who receives how much and when.
function mayDeliver(client: Client, event: NostrEvent): boolean {
  if (!GIFT_WRAP_KINDS.has(event.kind) || !giftWrapReadAuth()) return true;
  const keys = authedKeys(client);
  return keys !== undefined && event.tags.some((tag) => tag[0] === 'p' && keys.has(tag[1]));
}

// A filter that names a gift-wrap kind and a recipient this connection has not
// proved. Such a REQ is answered with auth-required so the client authenticates
// and asks again, rather than getting an empty result. Any other filter is
// served without the wraps it may not read (see mayQueryGiftWraps).
function needsAuthToRead(client: Client, filter: Filter): boolean {
  if (!giftWrapReadAuth()) return false;
  if (!filter.kinds?.some((kind) => GIFT_WRAP_KINDS.has(kind))) return false;
  const recipients = filter['#p'];
  if (!recipients) return false;
  const keys = authedKeys(client);
  return !keys || !recipients.every((key) => keys.has(key));
}

// Whether a filter may match gift wraps: only when every recipient it names
// is proved. Otherwise the query leaves them out in SQL, so a hidden wrap
// cannot use a result slot or move a history cursor, which would reveal its
// id, date and count even though the event itself is never sent.
function mayQueryGiftWraps(client: Client, filter: Filter): boolean {
  if (!giftWrapReadAuth()) return true;
  const recipients = filter['#p'];
  const keys = authedKeys(client);
  return recipients !== undefined && keys !== undefined && recipients.every((key) => keys.has(key));
}

function issueAuthChallenge(client: Client): void {
  client.challenge = randomBytes(32).toString('hex');
  client.auth = undefined;
  send(client.ws, ['AUTH', client.challenge]);
}

function ensureAuthChallenge(client: Client): void {
  if (!client.challenge || (client.auth && client.auth.url !== authScope(client))) {
    issueAuthChallenge(client);
  }
}

function handleAuth(client: Client, raw: unknown): void {
  const id = eventIdOf(raw);
  if (!id) {
    send(client.ws, ['NOTICE', 'invalid: missing auth event id']);
    penalize(client, 'malformed messages', STRIKE.malformedMessage);
    return;
  }
  // A forged or corrupted proof is an offence like any invalid event. A
  // well-formed proof for a stale challenge or another URL is not: a client can
  // innocently answer a challenge the relay has since replaced.
  if (!validateEvent(raw) || !verifyEventId(raw) || !verifySignature(raw)) {
    send(client.ws, ['OK', id, false, 'invalid: invalid authentication event']);
    penalize(client, 'invalid events', STRIKE.invalidEvent);
    return;
  }
  const scope = authScope(client);
  if (!client.challenge || !scope ||
      raw.kind !== AUTH_EVENT_KIND || raw.content !== '' ||
      Math.abs(Date.now() / 1000 - raw.created_at) > AUTH_CLOCK_SKEW_SECONDS ||
      raw.tags.filter((tag) => tag[0] === 'challenge').length !== 1 ||
      raw.tags.filter((tag) => tag[0] === 'relay').length !== 1 ||
      !raw.tags.some(([key, value]) => key === 'challenge' && value === client.challenge) ||
      !raw.tags.some(([key, value]) => key === 'relay' && value !== undefined && proofNamesThisRelay(client, scope, value))) {
    send(client.ws, ['OK', id, false, 'invalid: invalid authentication event']);
    return;
  }
  // A private relay stores allowlisted identities only, bounding session state
  // by the configured list; otherwise any key may prove itself, up to a cap.
  if (isPrivateRelay() && !allowedRelayKeys().has(raw.pubkey)) {
    send(client.ws, ['OK', id, false, 'restricted: public key is not allowed']);
    return;
  }
  if (client.auth?.url !== scope) client.auth = { url: scope, keys: new Set() };
  if (!client.auth.keys.has(raw.pubkey) && client.auth.keys.size >= MAX_AUTH_KEYS_PER_CONNECTION) {
    send(client.ws, ['OK', id, false, 'restricted: too many authenticated keys on this connection']);
    return;
  }
  client.auth.keys.add(raw.pubkey);
  send(client.ws, ['OK', id, true, '']);
}

const clients = new Set<Client>();
const clientLeases = new Map<Client, string>();
let lastIpStatePrune = 0;
let maxConnectionsSeen = 0;

// Emitted whenever live stats change (connection open/close, event stored)
// so the admin panel can push instant updates over Server-Sent Events.
export const relayEvents = new EventEmitter();

// Record an offence against the client's IP; if that bans it, drop every
// open connection from the IP.
function penalize(client: Client, reason: string, weight: number): void {
  if (strike(client.ip, reason, weight)) dropIp(client.ip);
}

function dropIp(ip: string): void {
  relayEvents.emit('stats');
  for (const c of clients) {
    if (c.ip !== ip) continue;
    send(c.ws, ['NOTICE', 'blocked: your address has been banned']);
    try {
      c.ws.terminate();
    } catch {
      // best-effort
    }
  }
}

function sendFrame(ws: WebSocket, frame: string): void {
  if (ws.readyState !== WebSocket.OPEN) return;
  if (ws.bufferedAmount > SEND_BUFFER_HARD_LIMIT_BYTES) {
    try {
      ws.terminate();
    } catch {
      // best-effort
    }
    return;
  }
  ws.send(frame);
}

function send(ws: WebSocket, msg: unknown[]): void {
  sendFrame(ws, JSON.stringify(msg));
}

// NIP-01 allows ids and authors to be full 64-char hex values or prefixes.
function matchesHexFilter(value: string, candidates: string[]): boolean {
  return candidates.some((c) => value.startsWith(c));
}

function matchesFilter(event: NostrEvent, filter: Filter): boolean {
  if (filter.ids && !matchesHexFilter(event.id, filter.ids)) return false;
  if (filter.authors && !matchesHexFilter(event.pubkey, filter.authors)) return false;
  if (filter.kinds && !filter.kinds.includes(event.kind)) return false;
  if (filter.excludeKinds?.includes(event.kind)) return false;
  if (filter.since != null && event.created_at < filter.since) return false;
  if (filter.until != null && event.created_at > filter.until) return false;

  for (const [key, vals] of Object.entries(filter)) {
    if (!isTagFilterKey(key)) continue;
    const tagName = key.slice(1);
    const values = vals as string[];
    const found = event.tags.some(t => t[0] === tagName && values.includes(t[1]));
    if (!found) return false;
  }
  return true;
}

function matchesSubscription(event: NostrEvent, sub: Subscription): boolean {
  return sub.filters.some(f => matchesFilter(event, f));
}

function isStringArray(v: unknown, max: number): v is string[] {
  return Array.isArray(v) && v.length <= max && v.every(x => typeof x === 'string');
}

function isInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v);
}

// ids and authors are lowercase hex: full 64-char values or NIP-01 prefixes.
// Anything else can never match a stored event.
const HEX_PREFIX = /^[0-9a-f]{1,64}$/;

function isHexPrefixArray(v: unknown, max: number): v is string[] {
  return Array.isArray(v) && v.length <= max && v.every((x) => typeof x === 'string' && HEX_PREFIX.test(x));
}

// Validate a REQ filter and return a copy holding only the fields the relay
// uses, or null when it is malformed. A subscription's filters live as long as
// the subscription and are matched against every live event, so the raw object
// is not kept: unknown fields (ignored, per NIP-01) would otherwise be retained
// at full size, and a filter with tens of thousands of keys costs far more
// memory than its JSON. Tag keys are capped for the same reason.
function parseFilter(f: unknown): Filter | null {
  if (typeof f !== 'object' || f === null || Array.isArray(f)) return null;
  const maxArray = settings.getInt('MAX_FILTER_ARRAY');
  const out: Filter = {};
  let tagKeys = 0;
  for (const [key, value] of Object.entries(f as Record<string, unknown>)) {
    if (key === 'ids' || key === 'authors') {
      if (!isHexPrefixArray(value, maxArray)) return null;
      out[key] = value;
    } else if (key === 'kinds') {
      if (!Array.isArray(value) || value.length > maxArray || !value.every(v => isInt(v))) return null;
      out.kinds = value as number[];
    } else if (key === 'since' || key === 'until') {
      if (!isInt(value)) return null;
      out[key] = value;
    } else if (key === 'limit') {
      if (!isInt(value) || value < 0) return null;
      out.limit = value;
    } else if (key === 'locapeer_page') {
      if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
      const before = (value as Record<string, unknown>).before;
      if (before === undefined) {
        out.locapeer_page = {};
      } else {
        if (typeof before !== 'object' || before === null || Array.isArray(before)) return null;
        const { created_at, id } = before as Record<string, unknown>;
        if (!isInt(created_at) || !Number.isSafeInteger(created_at) || created_at < 0 ||
            !isHex64(id)) return null;
        out.locapeer_page = { before: { created_at, id } };
      }
    } else if (isTagFilterKey(key)) {
      // NIP-01 tag filters
      if (++tagKeys > MAX_TAG_FILTER_KEYS || !isStringArray(value, maxArray)) return null;
      out[key] = value;
    }
    // Unknown fields are allowed and ignored, per NIP-01.
  }
  return out;
}

function broadcastEvent(event: NostrEvent): void {
  let serialized: string | undefined;
  for (const client of clients) {
    if (client.ws.readyState !== WebSocket.OPEN) continue;
    if (!privateRelayAllows(client)) {
      ensureAuthChallenge(client);
      continue;
    }
    if (!mayDeliver(client, event)) continue;
    for (const sub of client.subs.values()) {
      if (matchesSubscription(event, sub)) {
        serialized ??= JSON.stringify(event);
        sendFrame(client.ws, `["EVENT",${JSON.stringify(sub.id)},${serialized}]`);
      }
    }
  }
}

// Spend one unit of the author's write allowance. Kind-5 deletions are exempt so
// an author can always retract events. A gift wrap's author is a key made for
// that one event, so counting it would limit nothing: a wrap spends the sending
// address's allowance and its recipient's instead, which bounds both a flood
// from one place and one aimed at one person from many.
function acquireAuthorWrite(client: Client, event: NostrEvent): boolean {
  if (event.kind === DELETION_KIND) return true;
  const limit = settings.getInt('AUTHOR_EVENT_LIMIT');
  const window = settings.getInt('AUTHOR_EVENT_WINDOW_SECONDS');
  if (!GIFT_WRAP_KINDS.has(event.kind)) return tryAcquireAuthorWrite(event.pubkey, limit, window);
  if (!tryAcquireAuthorWrite(`wrap-ip:${client.ip}`, limit, window)) return false;
  const recipient = event.tags.find((tag) => tag[0] === 'p')?.[1];
  return recipient === undefined || tryAcquireAuthorWrite(`wrap-p:${recipient}`, limit, window);
}

// A database failure (a lock held past the busy timeout, a full disk) is not
// the publisher's fault. NIP-01 requires an OK for every EVENT, and "error:"
// tells the client the event was not stored so it keeps it queued and retries.
function refuseOnStorageError(client: Client, id: string, err: unknown): void {
  error(`[!] ${clientAddressForLog(client.ip)} could not store event:`, err);
  send(client.ws, ['OK', id, false, 'error: the relay could not store the event, try again later']);
}

function handleEvent(client: Client, data: unknown[]): void {
  const raw = data[1];
  if (!validateEvent(raw)) {
    // Answer with OK when the id is readable so the publisher can settle the
    // event (NIP-01); otherwise there is nothing to correlate a reply with.
    const id = eventIdOf(raw);
    send(client.ws, id
      ? ['OK', id, false, 'invalid: event structure invalid']
      : ['NOTICE', 'invalid: event structure invalid']);
    penalize(client, 'invalid events', STRIKE.invalidEvent);
    return;
  }
  if (raw.kind === AUTH_EVENT_KIND) {
    send(client.ws, ['OK', raw.id, false, 'invalid: authentication events must use AUTH']);
    return;
  }
  const { id, pubkey, created_at, kind, tags, content, sig } = raw;
  const event: NostrEvent = { id, pubkey, created_at, kind, tags, content, sig };

  // Cheap and before the hash/signature work: a future timestamp cannot be
  // allowed to sit ahead of real events or escape the retention cutoff.
  if (event.created_at > Math.floor(Date.now() / 1000) + MAX_FUTURE_SKEW_SECONDS) {
    send(client.ws, ['OK', event.id, false, 'invalid: created_at is too far in the future']);
    return;
  }

  // Cheap checks first: the serialized form is needed for both the size cap
  // and the id hash, so compute it once here.
  const serialized = serializeEvent(event);
  if (Buffer.byteLength(serialized, 'utf8') > settings.getInt('MAX_EVENT_SIZE')) {
    send(client.ws, ['OK', event.id, false, 'invalid: event too large']);
    return;
  }

  if (event.tags.length > settings.getInt('MAX_EVENT_TAGS')) {
    send(client.ws, ['OK', event.id, false, 'invalid: too many tags']);
    return;
  }

  if (!verifyEventId(event, serialized)) {
    send(client.ws, ['OK', event.id, false, 'invalid: id does not match']);
    penalize(client, 'invalid events', STRIKE.invalidEvent);
    return;
  }

  // Signature verification is the most expensive check; run it last.
  if (!verifySignature(event)) {
    send(client.ws, ['OK', event.id, false, 'invalid: signature verification failed']);
    penalize(client, 'invalid events', STRIKE.invalidEvent);
    return;
  }

  // NIP-40: an event whose expiration has passed must not be stored. Checked
  // after the signature so only authentic events are judged.
  const expiresAt = expirationOf(event.tags);
  if (expiresAt !== null && expiresAt <= Math.floor(Date.now() / 1000)) {
    send(client.ws, ['OK', event.id, false, 'invalid: event has expired']);
    return;
  }

  // NIP-01: ephemeral events (kinds 20000-29999) are delivered to live
  // subscribers but never stored, so no REQ can return them and a restart
  // loses them. Being unstored, they skip the storage checks below.
  const ephemeral = event.kind >= 20000 && event.kind < 30000;

  if (ephemeral) {
    let allowed: boolean;
    try {
      allowed = acquireAuthorWrite(client, event);
    } catch (err) {
      refuseOnStorageError(client, event.id, err);
      return;
    }
    if (!allowed) {
      send(client.ws, ['OK', event.id, false, 'rate-limited: too many events from this author']);
      return;
    }
    send(client.ws, ['OK', event.id, true, '']);
    broadcastEvent(event);
    return;
  }

  let saved: SaveResult;
  try {
    saved = saveEvent(event, () => acquireAuthorWrite(client, event));
  } catch (err) {
    refuseOnStorageError(client, event.id, err);
    return;
  }
  if (saved === 'deleted' || saved === 'rate-limited') {
    send(client.ws, ['OK', event.id, false, saved === 'deleted'
      ? 'blocked: event was deleted by its author'
      : 'rate-limited: too many events from this author']);
    return;
  }
  if (saved === 'stale') {
    // NIP-01: a replaceable or addressable event keeps only its newest version,
    // so an older one is refused rather than stored next to it.
    send(client.ws, ['OK', event.id, false, 'duplicate: a newer version of this event is already stored']);
    return;
  }
  if (saved === 'duplicate') {
    send(client.ws, ['OK', event.id, true, 'duplicate: already have this event']);
    return;
  }

  send(client.ws, ['OK', event.id, true, '']);
  broadcastEvent(event);
  relayEvents.emit('stats');
}

// Resolve true once the client's send buffer has drained below the low-water
// mark, or false when the socket or the subscription is gone. There is no time limit here: how long
// a drain takes says how slow the link is, not whether the client is reading.
// The keepalive terminates a client that has stopped reading.
function waitForSendBuffer(client: Client, sub: Subscription): Promise<boolean> {
  const { ws } = client;
  if (ws.bufferedAmount <= SEND_LOW_WATER_BYTES) return Promise.resolve(true);
  return new Promise((resolve) => {
    const check = (): void => {
      if (ws.readyState !== WebSocket.OPEN || !isActive(client, sub)) return resolve(false);
      if (ws.bufferedAmount <= SEND_LOW_WATER_BYTES) return resolve(true);
      setTimeout(check, SEND_DRAIN_POLL_MS);
    };
    setTimeout(check, SEND_DRAIN_POLL_MS);
  });
}

// Send one frame and resolve when ws has flushed it to the socket, so the
// caller can apply backpressure between frames instead of queueing them all.
function sendAndFlush(ws: WebSocket, msg: unknown[]): Promise<boolean> {
  return new Promise((resolve) => {
    if (ws.readyState !== WebSocket.OPEN) return resolve(false);
    try {
      ws.send(JSON.stringify(msg), (err) => resolve(!err));
    } catch {
      resolve(false);
    }
  });
}

// Bytes this connection may fetch for one page right now: what is left of its
// budget, split between its live streams. The paged reader fits the page to it
// by measuring each candidate row, so a page cannot overshoot by holding 50
// events that happen to be larger than the previous page's average.
function streamPageBudget(client: Client): number {
  const streams = Math.max(1, client.streams);
  const available = REQ_RETAINED_BYTES_PER_CONNECTION - client.retainedBytes;
  return Math.max(1, Math.floor(available / streams));
}

function sendPing(client: Client): number {
  client.pingSeq += 1;
  client.ws.ping(String(client.pingSeq));
  client.pendingPings.push({ seq: client.pingSeq, bytes: client.socket.bytesWritten });
  return client.pingSeq;
}

function handlePong(client: Client, data: string): void {
  client.alive = true;
  // A pong without a number (from an intermediary that rewrites it) counts as
  // an answer to every ping so far, so it cannot stall a stream.
  const seq = Number(data);
  client.pongSeq = seq > 0 ? Math.max(client.pongSeq, seq) : client.pingSeq;
  while (client.pendingPings.length && client.pendingPings[0].seq <= client.pongSeq) {
    client.readBytes = client.pendingPings.shift()!.bytes;
  }
}

// Resolve true once the client has answered the given ping, or false when the
// connection closes. The keepalive terminates a client that never answers.
function waitForPong(client: Client, seq: number): Promise<boolean> {
  if (client.pongSeq >= seq) return Promise.resolve(true);
  const { ws } = client;
  if (ws.readyState !== WebSocket.OPEN) return Promise.resolve(false);
  return new Promise((resolve) => {
    const finish = (answered: boolean): void => {
      ws.off('pong', onPong);
      ws.off('close', onClose);
      resolve(answered);
    };
    const onPong = (): void => {
      if (client.pongSeq >= seq) finish(true);
    };
    const onClose = (): void => finish(false);
    ws.on('pong', onPong);
    ws.on('close', onClose);
  });
}

// Wait until no other stream on this connection is writing a stored event, and
// return the function that passes the turn on. Streams take turns in order, so
// the limits on queued bytes hold for the connection however many subscriptions
// it opens, instead of each one queueing its own event on top.
// Null when the subscription ended first; its place in the queue is given up.
async function takeSendTurn(client: Client, sub: Subscription): Promise<(() => void) | null> {
  const previous = client.sendTurn;
  let release!: () => void;
  client.sendTurn = new Promise((resolve) => {
    release = resolve;
  });
  if (await unlessEnded(client, sub, previous.then(() => true))) return release;
  void previous.then(release);
  return null;
}

// False once the subscription was closed or replaced.
function isActive(client: Client, sub: Subscription): boolean {
  return client.subs.get(sub.id) === sub;
}

// The outcome of a wait, or false as soon as the subscription ends. A stream
// holds a page of events while it waits, so one whose subscription is gone has
// to let go at once: a client that withholds its pong while it reuses one
// subscription id would otherwise add a page with every REQ.
function unlessEnded(client: Client, sub: Subscription, wait: Promise<boolean>): Promise<boolean> {
  if (!isActive(client, sub)) return Promise.resolve(false);
  return new Promise((resolve) => {
    const finish = (outcome: boolean): void => {
      sub.cancelWait = undefined;
      resolve(outcome);
    };
    sub.cancelWait = () => finish(false);
    void wait.then(finish);
  });
}

// Stream a stored result set to one subscription a page at a time, releasing
// each event as soon as it is flushed and pausing whenever the client stops
// draining its socket. Stops early when the subscription is closed or replaced,
// or when the connection closes.
async function streamStoredEvents(
  client: Client,
  sub: Subscription,
  pages: Generator<StoredEvent[]>
): Promise<void> {
  client.streams += 1;
  const paginated = Boolean(sub.filters[0].locapeer_page);
  let before: HistoryCursor | undefined;
  try {
    for (;;) {
      // CLOSE, or a new REQ reusing the id, ends this stream.
      if (!isActive(client, sub) || !privateRelayAllows(client)) return;
      if (
        client.ws.bufferedAmount > SEND_HIGH_WATER_BYTES &&
        !(await waitForSendBuffer(client, sub))
      ) {
        return;
      }

      if (!isActive(client, sub) || !privateRelayAllows(client)) return;
      const next = pages.next();
      if (next.done) break;

      const page = next.value;
      let held = page.reduce((total, entry) => total + entry.bytes, 0);
      page.reverse();
      client.retainedBytes += held;
      try {
        while (page.length) {
          const releaseTurn = await takeSendTurn(client, sub);
          if (!releaseTurn) return;
          try {
            if (!(await unlessEnded(client, sub, client.acked))) return;
            if (
              client.ws.bufferedAmount > SEND_HIGH_WATER_BYTES &&
              !(await waitForSendBuffer(client, sub))
            ) {
              return;
            }
            // A CLOSE or replacement could arrive during any of these waits.
            if (!isActive(client, sub) || !privateRelayAllows(client)) return;
            const entry = page.pop()!;
            if ((entry.expiresAt === null || entry.expiresAt > Math.floor(Date.now() / 1000)) &&
                mayDeliver(client, entry.event)) {
              if (!(await sendAndFlush(client.ws, ['EVENT', sub.id, entry.event]))) return;
              client.unackedBytes += entry.bytes;
              if (client.unackedBytes >= STREAM_ACK_BYTES) {
                client.unackedBytes = 0;
                client.acked = waitForPong(client, sendPing(client));
              }
            }
            if (paginated) before = { created_at: entry.event.created_at, id: entry.event.id };
            held -= entry.bytes;
            client.retainedBytes -= entry.bytes;
          } finally {
            releaseTurn();
          }
        }
      } finally {
        // Anything still unsent when the stream stopped is released here.
        client.retainedBytes -= held;
      }
    }
    if (paginated) {
      send(client.ws, ['EOSE', sub.id, { before }]);
    } else {
      send(client.ws, ['EOSE', sub.id]);
    }
  } catch (err) {
    error(`[!] ${clientAddressForLog(client.ip)} stream error:`, err);
    send(client.ws, ['NOTICE', 'error: internal error']);
  } finally {
    client.streams -= 1;
    // Stop the generator early so an abandoned stream reads no more rows.
    try {
      pages.return(undefined);
    } catch {
      // best-effort
    }
  }
}

function handleReq(client: Client, data: unknown[]): void {
  const subId = data[1];
  if (typeof subId !== 'string' || subId.length === 0 || subId.length > 64) {
    send(client.ws, ['NOTICE', 'invalid: subscription id must be a string of 1-64 chars']);
    penalize(client, 'malformed messages', STRIKE.malformedMessage);
    return;
  }

  const maxSubs = settings.getInt('MAX_SUBS');
  if (client.subs.size >= maxSubs && !client.subs.has(subId)) {
    // CLOSED, not NOTICE: the client must learn this REQ will never see EOSE.
    send(client.ws, ['CLOSED', subId, `error: max ${maxSubs} subscriptions per connection`]);
    return;
  }

  const rawFilters = data.slice(2);
  const maxFilters = settings.getInt('MAX_FILTERS');
  if (!rawFilters.length || rawFilters.length > maxFilters) {
    send(client.ws, ['NOTICE', 'invalid: expected 1 to ' + maxFilters + ' filters']);
    penalize(client, 'malformed messages', STRIKE.malformedMessage);
    return;
  }

  const filters: Filter[] = [];
  for (const raw of rawFilters) {
    const filter = parseFilter(raw);
    if (!filter || (filter.locapeer_page && (
      rawFilters.length !== 1 || filter.since === undefined || filter['#p']?.length !== 1 ||
      !isHex64(filter['#p'][0])
    ))) {
      send(client.ws, ['NOTICE', 'invalid: malformed filter']);
      penalize(client, 'malformed messages', STRIKE.malformedMessage);
      return;
    }
    filters.push(filter);
  }

  if (filters.some((filter) => needsAuthToRead(client, filter))) {
    // CLOSED ends the subscription (NIP-01), so a previous one under this id
    // goes too. The client answers the challenge and sends the REQ again.
    handleClose(client, ['CLOSE', subId]);
    ensureAuthChallenge(client);
    send(client.ws, ['CLOSED', subId, 'auth-required: authenticate as the recipient to read gift wraps']);
    return;
  }
  for (const filter of filters) {
    if (!mayQueryGiftWraps(client, filter)) filter.excludeKinds = [...GIFT_WRAP_KINDS];
  }

  // A REQ reusing an id replaces that subscription, so its filters stop counting.
  const bytes = Buffer.byteLength(JSON.stringify(filters));
  const replaced = client.subs.get(subId)?.bytes ?? 0;
  if (client.filterBytes - replaced + bytes > SUB_FILTER_BYTES_PER_CONNECTION) {
    // CLOSED ends the subscription (NIP-01), so a refused replacement must not
    // leave the previous one under this id still delivering events and holding
    // its share of the budget.
    handleClose(client, ['CLOSE', subId]);
    send(client.ws, ['CLOSED', subId, 'error: subscription filters on this connection are too large']);
    return;
  }

  const sub: Subscription = { id: subId, filters, bytes };
  client.filterBytes += bytes - replaced;
  const previous = client.subs.get(subId);
  client.subs.set(subId, sub);
  previous?.cancelWait?.();

  // Streamed, not awaited: events are read and written a page at a time as the
  // client drains, so the process stays responsive to CLOSE, to EVENTs on other
  // connections, and to the admin panel while a large result set is delivered.
  // The page size is chosen per page from what the connection can still hold.
  void streamStoredEvents(client, sub, iterateEventPages(filters, () => streamPageBudget(client)));
}

function handleClose(client: Client, data: unknown[]): void {
  const subId = data[1];
  if (typeof subId !== 'string') {
    send(client.ws, ['NOTICE', 'invalid: subscription id must be a string']);
    penalize(client, 'malformed messages', STRIKE.malformedMessage);
    return;
  }
  const sub = client.subs.get(subId);
  if (!sub) return;
  client.subs.delete(subId);
  sub.cancelWait?.();
  client.filterBytes -= sub.bytes;
}

// A 64-char hex event id from an EVENT payload, if it has one.
function eventIdOf(raw: unknown): string | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const id = (raw as Record<string, unknown>).id;
  return isHex64(id) ? id : null;
}

// Token bucket: refill by elapsed time, reject messages once the bucket is
// empty, and close the connection after too many consecutive violations.
// A throttled EVENT is answered with OK false "rate-limited:" (NIP-01) so the
// publisher keeps it queued and retries, instead of waiting for an OK that
// never comes and assuming the event was delivered.
function enforceRateLimit(client: Client, data: unknown): boolean {
  const now = Date.now();
  client.tokens = Math.min(
    settings.getInt('RATE_LIMIT_BURST'),
    client.tokens + ((now - client.lastRefill) / 1000) * settings.getInt('RATE_LIMIT_MESSAGES')
  );
  client.lastRefill = now;

  if (client.tokens >= 1) {
    client.tokens -= 1;
    client.violations = 0;
    return true;
  }

  client.violations += 1;
  const eventId = Array.isArray(data) && data[0] === 'EVENT' ? eventIdOf(data[1]) : null;
  if (eventId) {
    send(client.ws, ['OK', eventId, false, 'rate-limited: slow down']);
  }
  const closeAfter = Math.max(RATE_LIMIT_MAX_VIOLATIONS, settings.getInt('RATE_LIMIT_BURST'));
  if (client.violations >= closeAfter) {
    send(client.ws, ['NOTICE', 'error: rate limit exceeded, closing connection']);
    client.ws.close();
    if (!client.floodClosed) {
      client.floodClosed = true;
      penalize(client, 'message flooding', STRIKE.floodClosed);
    }
  } else if (Array.isArray(data) && data[0] === 'REQ' && data.length >= 3 && typeof data[1] === 'string') {
    // LocaPeer replays active subscriptions when it reconnects. A NOTICE alone
    // would leave it waiting for events and EOSE on a REQ we never registered.
    send(client.ws, ['NOTICE', 'rate-limited: reconnect to retry subscriptions']);
    client.ws.close(1013, 'Retry subscriptions');
  } else {
    send(client.ws, ['NOTICE', 'error: rate limit exceeded']);
  }
  return false;
}

function handleMessage(client: Client, raw: string): void {
  if (client.ws.readyState !== WebSocket.OPEN) return;

  // Parse before rate limiting so a throttled EVENT can be answered with OK.
  // ws already caps frames at maxPayload, which bounds the parse cost.
  let data: unknown[];
  try {
    data = JSON.parse(raw);
  } catch {
    if (!enforceRateLimit(client, null)) return;
    send(client.ws, ['NOTICE', 'error: failed to parse message']);
    penalize(client, 'malformed messages', STRIKE.malformedMessage);
    return;
  }

  if (!enforceRateLimit(client, data)) {
    // CLOSE only releases resources. Count it toward the limit, but still
    // remove the subscription because LocaPeer has already forgotten it.
    if (Array.isArray(data) && data[0] === 'CLOSE') handleClose(client, data);
    return;
  }

  if (!Array.isArray(data) || data.length < 2) {
    send(client.ws, ['NOTICE', 'error: message must be a non-empty JSON array']);
    penalize(client, 'malformed messages', STRIKE.malformedMessage);
    return;
  }

  const verb = data[0];
  try {
    if (verb === 'AUTH') {
      if (acceptsAuth()) return handleAuth(client, data[1]);
      // NIP-42 is a valid verb even when this relay does not require it (a
      // client may answer a challenge issued before private mode was turned
      // off), so it is declined without counting as a malformed message.
      const id = eventIdOf(data[1]);
      if (id) send(client.ws, ['OK', id, false, 'restricted: this relay does not require authentication']);
      return;
    }
    if ((verb === 'EVENT' || verb === 'REQ') && !privateRelayAllows(client)) {
      ensureAuthChallenge(client);
      const reason = 'auth-required: authenticate with an allowed public key';
      if (verb === 'REQ' && typeof data[1] === 'string' && data[1].length <= 64) {
        send(client.ws, ['CLOSED', data[1], reason]);
      } else {
        const id = eventIdOf(data[1]);
        send(client.ws, id ? ['OK', id, false, reason] : ['NOTICE', reason]);
      }
      return;
    }
    switch (verb) {
      case 'EVENT': return handleEvent(client, data);
      case 'REQ':   return handleReq(client, data);
      case 'CLOSE': return handleClose(client, data);
      default:
        send(client.ws, ['NOTICE', `error: unknown message type "${verb}"`]);
        penalize(client, 'malformed messages', STRIKE.malformedMessage);
    }
  } catch (err) {
    // Never let a single bad message take down the process.
    error(`[!] ${clientAddressForLog(client.ip)} handler error:`, err);
    send(client.ws, ['NOTICE', 'error: internal error']);
  }
}

function cleanupClient(client: Client, token: string): void {
  clients.delete(client);
  client.subs.clear();
  client.filterBytes = 0;
  clientLeases.delete(client);
  try {
    releaseConnectionLease(token);
  } catch (err) {
    error('[!] lease release error:', err);
  }
  relayEvents.emit('stats');
}

// Read once: NIP-11, the admin panel and every stats frame report it.
export const RELAY_VERSION: string = (() => {
  try {
    return (require('../package.json') as { version?: string }).version || 'unknown';
  } catch {
    return 'unknown';
  }
})();

// NIP-11 clients ask with Accept: application/nostr+json, but the header may
// list other types too or carry parameters ("application/nostr+json; q=1").
function acceptsNip11(accept: string | undefined): boolean {
  if (!accept) return false;
  return accept.split(',').some((part) => part.split(';')[0].trim().toLowerCase() === 'application/nostr+json');
}

// Build NIP-11 relay information response.
function buildNip11(): object {
  return {
    name: settings.getString('RELAY_NAME') || 'LocaPeer Relay',
    description: settings.getString('RELAY_DESCRIPTION') || 'A self-hosted Nostr relay.',
    contact: settings.getString('RELAY_CONTACT') || undefined,
    supported_nips: acceptsAuth() ? [1, 9, 11, 40, 42] : [1, 9, 11, 40],
    software: 'locapeer-relay',
    version: RELAY_VERSION,
    limitation: {
      max_message_length: WS_MAX_PAYLOAD,
      max_subscriptions: settings.getInt('MAX_SUBS'),
      max_filters: settings.getInt('MAX_FILTERS'),
      max_limit: MAX_QUERY_LIMIT,
      max_subid_length: 64,
      max_event_tags: settings.getInt('MAX_EVENT_TAGS'),
      max_content_length: settings.getInt('MAX_EVENT_SIZE'),
      auth_required: isPrivateRelay(),
      payment_required: false,
    },
  };
}

export function createRelay(port: number): http.Server {
  // Finish upgrading a database written by an older release: rows get their
  // stored size in the background so REQ pages can be sized without reading them.
  runSizeBackfill();
  // Record NIP-40 expirations for existing rows, then prune the expired ones.
  runExpirationBackfill();

  // Publish this process's buffer totals so every process sharing the database
  // can report the fleet's gauges, not just its own.
  try {
    initProcessStats(PROCESS_ID);
  } catch (err) {
    error('[!] process stats init error:', err);
  }
  const publishProcessStats = (): void => {
    try {
      recordProcessStats(PROCESS_ID, getBufferedSendBytes(), getRetainedReqBytes());
    } catch (err) {
      error('[!] process stats error:', err);
    }
  };
  publishProcessStats();
  const processStatsTimer = setInterval(publishProcessStats, PROCESS_STATS_INTERVAL_MS);
  processStatsTimer.unref();

  // Create an HTTP server so we can handle NIP-11 requests before the
  // WebSocket upgrade. ws attaches to the 'upgrade' event.
  const httpServer = http.createServer();
  const wss = new WebSocketServer({ noServer: true, maxPayload: WS_MAX_PAYLOAD });

  // Keep leases for this process's connections alive, prune idle per-IP rate
  // state, and pick up settings changes made in another process. unref() so
  // the timer never keeps the process alive by itself.
  const heartbeat = setInterval(() => {
    const now = Date.now();
    settings.reloadIfStale();
    if (now - lastIpStatePrune >= IP_STATE_PRUNE_INTERVAL_MS) {
      lastIpStatePrune = now;
      try {
        pruneIpState(now - IP_STATE_IDLE_MS);
      } catch (err) {
        error('[!] ip state prune error:', err);
      }
    }
    // Retention: prune events older than RETENTION_DAYS (if > 0).
    if (now - lastRetentionCheck >= RETENTION_CHECK_INTERVAL_MS) {
      lastRetentionCheck = now;
      const days = settings.getInt('RETENTION_DAYS');
      if (days > 0) runRetention(days);
    }
    // Reclaim space freed by deletes and fold the WAL back into the file.
    if (now - lastMaintenanceCheck >= MAINTENANCE_INTERVAL_MS) {
      lastMaintenanceCheck = now;
      runMaintenance();
    }
    for (const [client, token] of clientLeases) {
      if (client.ws.readyState === WebSocket.OPEN) {
        try {
          renewConnectionLease(token, CONN_LEASE_TTL_MS);
        } catch (err) {
          error('[!] lease renew error:', err);
        }
      }
    }
  }, CONN_LEASE_HEARTBEAT_MS);
  heartbeat.unref();

  // WebSocket-level keepalive: ping every client, and terminate any that did
  // not answer the previous ping (gone or wedged) once it had time to read what
  // was sent before it and to finish what it is sending. terminate() fires the 'close' handler, which releases
  // the connection lease and cleans up. The interval is re-read from settings on
  // every round, so admin panel changes apply without a restart.
  function pingRound(): void {
    for (const client of clients) {
      if (client.ws.readyState !== WebSocket.OPEN) continue;
      const now = Date.now();
      const received = client.socket.bytesRead;
      const sending = received - client.receivedBytes >= KEEPALIVE_MIN_UPLOAD_BYTES;
      client.receivedBytes = received;
      if (!client.alive) {
        if (now < client.patientUntil) continue;
        if (sending && now - client.pingedAt < KEEPALIVE_MAX_PATIENCE_MS) continue;
        try {
          client.ws.terminate();
        } catch (err) {
          error('[!] keepalive terminate error:', err);
        }
        continue;
      }
      client.alive = false;
      try {
        const unread = client.socket.bytesWritten - client.readBytes;
        client.pingedAt = now;
        client.patientUntil = now +
          Math.min(KEEPALIVE_MAX_PATIENCE_MS, (unread / KEEPALIVE_MIN_BYTES_PER_SECOND) * 1000);
        sendPing(client);
      } catch (err) {
        error('[!] keepalive ping error:', err);
      }
    }
  }
  function scheduleNextPing(): void {
    const timer = setTimeout(() => {
      pingRound();
      scheduleNextPing();
    }, settings.getInt('WS_PING_INTERVAL_MS'));
    timer.unref();
  }
  scheduleNextPing();

  // Handle HTTP requests: NIP-11 relay information.
  httpServer.on('request', (req: http.IncomingMessage, res: http.ServerResponse) => {
    const pathname = (req.url ?? '/').split('?')[0];
    if (req.method === 'GET' && (pathname === '/' || pathname === '')) {
      // Check for NIP-11 Accept header.
      if (acceptsNip11(req.headers.accept)) {
        res.writeHead(200, {
          'Content-Type': 'application/nostr+json',
          'Access-Control-Allow-Origin': '*',
        });
        res.end(JSON.stringify(buildNip11()));
        return;
      }
      // Regular HTTP request - return 426 Upgrade Required.
      res.writeHead(426, { 'Content-Type': 'text/plain' });
      res.end('426 Upgrade Required');
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('404 Not Found');
  });

  // Handle WebSocket upgrades, passing to ws.
  httpServer.on('upgrade', (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    // Node hands the raw socket over with no 'error' listener. ws adds its own
    // inside handleUpgrade, but a socket refused below never reaches it, and a
    // peer that resets after the 403 would otherwise raise an unhandled
    // ECONNRESET and take the whole process down.
    socket.on('error', () => socket.destroy());

    // Refuse banned addresses before the WebSocket handshake. A 403 makes
    // clients back off (LocaPeer treats it as a failed connect), whereas an
    // accepted-then-closed socket would invite an immediate reconnect.
    if (isBanned(getClientIp(req))) {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req);
    });
  });

  wss.on('connection', (ws: WebSocket, req: IncomingMessage) => {
    const ip = getClientIp(req);
    ws.on('error', (err: Error & { code?: string }) => {
      error(`[!] ${clientAddressForLog(ip)} error:`, err.message);
      // ws reports a framing violation by the peer (a frame over maxPayload,
      // invalid UTF-8, a bad opcode or close code, an unmasked frame) with a
      // WS_ERR_* code and closes the socket. Socket errors (resets, timeouts)
      // have no such code: they are network trouble, not misbehaviour.
      if (typeof err.code === 'string' && err.code.startsWith('WS_ERR_')) {
        if (strike(ip, 'protocol violations', STRIKE.protocolViolation)) dropIp(ip);
      }
    });

    // Fast local pre-filter before any DB work.
    if (clients.size >= settings.getInt('MAX_CONNECTIONS')) {
      send(ws, ['NOTICE', 'error: server at max connections, try again later']);
      ws.close();
      return;
    }

    // Cross-process per-IP rate bucket for connection attempts.
    // A database failure refuses the connection (fail closed) but is not the
    // client's offence, so only a genuine rate-limit hit earns a strike.
    let rateOk: boolean;
    try {
      rateOk = tryAcquireIpRate(ip, settings.getInt('IP_CONNECT_RATE'), settings.getInt('IP_CONNECT_BURST'));
    } catch (err) {
      error('[!] ip rate error:', err);
      send(ws, ['NOTICE', 'error: server busy, try again later']);
      ws.close();
      return;
    }
    if (!rateOk) {
      if (strike(ip, 'connection flooding', STRIKE.connectRateLimited)) dropIp(ip);
      send(ws, ['NOTICE', 'error: connection rate limit exceeded, try again later']);
      ws.close();
      return;
    }

    // Cross-process global and per-IP concurrent caps, one atomic lease step.
    const leaseToken = randomBytes(16).toString('hex');
    let lease: LeaseAcquireResult = 'max-connections';
    try {
      lease = acquireConnectionLease({
        token: leaseToken,
        pid: process.pid,
        ip,
        ttlMs: CONN_LEASE_TTL_MS,
        maxConnections: settings.getInt('MAX_CONNECTIONS'),
        maxConnectionsPerIp: settings.getInt('MAX_CONNECTIONS_PER_IP'),
      });
    } catch (err) {
      error('[!] lease acquire error:', err);
    }
    if (lease !== 'ok') {
      const message = lease === 'max-per-ip'
        ? 'error: too many connections from your address'
        : 'error: server at max connections (global), try again later';
      send(ws, ['NOTICE', message]);
      ws.close();
      return;
    }

    const client: Client = {
      ws,
      socket: req.socket,
      subs: new Map(),
      ip,
      host: typeof req.headers.host === 'string' ? req.headers.host : undefined,
      streams: 0,
      retainedBytes: 0,
      sendTurn: Promise.resolve(),
      unackedBytes: 0,
      acked: Promise.resolve(true),
      pingSeq: 0,
      pongSeq: 0,
      pendingPings: [],
      readBytes: 0,
      pingedAt: 0,
      patientUntil: 0,
      receivedBytes: 0,
      filterBytes: 0,
      tokens: settings.getInt('RATE_LIMIT_BURST'),
      lastRefill: Date.now(),
      violations: 0,
      alive: true,
      floodClosed: false,
    };
    clients.add(client);
    if (clients.size > maxConnectionsSeen) {
      maxConnectionsSeen = clients.size;
    }
    clientLeases.set(client, leaseToken);
    relayEvents.emit('stats');
    log(`[+] ${clientAddressForLog(ip)} connected (total: ${clients.size})`);

    ws.on('message', (buf) => {
      handleMessage(client, buf.toString());
    });

    ws.on('pong', (data) => handlePong(client, data.toString()));

    ws.on('close', () => {
      cleanupClient(client, leaseToken);
      log(`[-] ${clientAddressForLog(ip)} disconnected (total: ${clients.size})`);
    });

    if (isPrivateRelay()) issueAuthChallenge(client);
    send(ws, ['NOTICE', 'welcome to locapeer-relay']);
  });

  // Start listening on the HTTP server (which also handles upgrades).
  httpServer.listen(port, () => {
    log(`locapeer-relay listening on ws://0.0.0.0:${port}`);
  });

  return httpServer;
}

// Terminate all connections for shutdown.
export function terminateAllConnections(): void {
  for (const client of clients) {
    try {
      client.ws.terminate();
    } catch {
      // best-effort
    }
  }
}

// Live stats for the admin panel. Connections and their per-IP split are
// served from the shared lease table (see db.ts); the peak below is this
// process's own, combined with the shared peak by the admin server.
export function getMaxConnectionsSeen(): number {
  return maxConnectionsSeen;
}

// Bytes of stored events currently held in fetched-but-unsent REQ pages across
// all connections. Exposed through /metrics to make the retention bound visible.
export function getRetainedReqBytes(): number {
  let total = 0;
  for (const client of clients) total += client.retainedBytes;
  return total;
}

// Bytes currently queued in ws send buffers across all connections. Exposed
// through /metrics to make backpressure visible in production.
export function getBufferedSendBytes(): number {
  let total = 0;
  for (const client of clients) total += client.ws.bufferedAmount;
  return total;
}

