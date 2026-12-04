import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';
import { NostrEvent, Filter } from './types';
import { isTagFilterKey } from './filter';
import { expirationOf } from './verify';
import { error } from './log';

export const DB_PATH = process.env.DB_PATH || path.join(process.cwd(), 'relay.db');

// Ensure the database directory exists before better-sqlite3 tries to open the file.
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

const db = new Database(DB_PATH);

db.pragma('journal_mode = WAL');
db.pragma('synchronous = NORMAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');

// Bytes returned to the filesystem by maintenance, reported in the admin panel
// and /metrics.
let reclaimedBytes = 0;

export function getReclaimedBytes(): number {
  return reclaimedBytes;
}

function logicalDbBytes(): number {
  const pageSize = db.pragma('page_size', { simple: true }) as number;
  const pageCount = db.pragma('page_count', { simple: true }) as number;
  return pageSize * pageCount;
}

// Incremental auto-vacuum returns deleted pages to the filesystem a batch at a
// time, so a retention prune can shrink the file without the long blocking
// VACUUM a full auto-vacuum needs. It has to be enabled before any table is
// created, which a new database accepts immediately; a database created by an
// older version needs one VACUUM to convert. That conversion happens here,
// before the relay starts accepting connections, so it never stalls traffic.
if ((db.pragma('auto_vacuum', { simple: true }) as number) !== 2) {
  const before = logicalDbBytes();
  try {
    db.pragma('auto_vacuum = INCREMENTAL');
    db.exec('VACUUM');
    // VACUUM writes through the WAL; fold it back so the truncation is on disk
    // (and in the reported database size) right away.
    checkpointWal();
    reclaimedBytes += Math.max(0, before - logicalDbBytes());
  } catch (err) {
    error('[!] could not enable incremental auto-vacuum:', err);
  }
}

// Per-event wire overhead (JSON framing, id, signature, tag separators) added
// to an event's content and tags when measuring how much a page will hold.
const FRAME_OVERHEAD_BYTES = 256;

// Size assumed for an event with no row in `event_sizes`: events written before
// that table existed, until the background backfill reaches them. It is the
// largest frame the relay accepts, so a page can never overshoot on them.
const UNKNOWN_EVENT_BYTES = 1024 * 1024;

// ---------------------------------------------------------------------------
// Schema and migrations
//
// `PRAGMA user_version` records the schema version. Each entry upgrades exactly
// one version, inside a transaction that also bumps the version, so a failed
// upgrade leaves the database on the version it started from. Migration 1 is
// the base schema (it also repairs missing indexes on older databases); later
// ones must stay idempotent for databases that already have part of the change.
// ---------------------------------------------------------------------------

const BASE_SCHEMA = `
  CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    kind INTEGER NOT NULL,
    tags TEXT NOT NULL,
    content TEXT NOT NULL,
    sig TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_pubkey ON events(pubkey);
  CREATE INDEX IF NOT EXISTS idx_kind ON events(kind);
  CREATE INDEX IF NOT EXISTS idx_created_at ON events(created_at);
  CREATE INDEX IF NOT EXISTS idx_kind_created ON events(kind, created_at);
  CREATE INDEX IF NOT EXISTS idx_pubkey_created ON events(pubkey, created_at);

  CREATE TABLE IF NOT EXISTS tags (
    event_id TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL,
    FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
  );
  CREATE INDEX IF NOT EXISTS idx_tags ON tags(name, value);
  -- Lets ON DELETE CASCADE find an event's tags without scanning the whole
  -- table; without it, deleting N events costs N full scans of tags.
  CREATE INDEX IF NOT EXISTS idx_tags_event ON tags(event_id);

  CREATE TABLE IF NOT EXISTS conn_leases (
    token TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    ip TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_conn_leases_expires ON conn_leases(expires_at);

  CREATE TABLE IF NOT EXISTS ip_state (
    ip TEXT PRIMARY KEY,
    tokens REAL NOT NULL,
    last_refill INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    action TEXT NOT NULL,
    ip TEXT,
    detail TEXT
  );
  CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);

  CREATE TABLE IF NOT EXISTS bans (
    ip TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    strikes INTEGER NOT NULL,
    ban_count INTEGER NOT NULL,
    banned_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_bans_expires ON bans(expires_at);
`;

const MIGRATIONS: Array<() => void> = [
  // 1: the base schema.
  () => db.exec(BASE_SCHEMA),
  // 2: store each event's size in a side table so a REQ page can be sized
  // without reading bodies. It is a table rather than a column on purpose: a
  // column added after the content column lands in the row's overflow chain, so
  // reading it would read the event body too, which is exactly what the size is
  // there to avoid. A row here is a few bytes and is found by primary key.
  // Existing rows are backfilled in the background.
  () => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS event_sizes (
        event_id TEXT PRIMARY KEY,
        bytes INTEGER NOT NULL,
        FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
      )
    `);
  },
  // 3: per-process live stats so the admin panel and /metrics cover every
  // relay process sharing this database, plus shared counters such as the
  // connection peak. A process row is a heartbeat, not a connection: rows are
  // ignored once stale, so a crashed process drops out on its own.
  () => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS relay_processes (
        process_id TEXT PRIMARY KEY,
        pid INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        send_bytes INTEGER NOT NULL,
        req_bytes INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS relay_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);
  },
  // 4: NIP-40 expiration timestamps. Expired events must not be served and are
  // pruned independently of the age-based retention window. A side table keeps
  // the REQ scan from touching event bodies; existing events are backfilled in
  // the background.
  () => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS event_expirations (
        event_id TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL,
        FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
      );
      CREATE INDEX IF NOT EXISTS idx_event_expirations_expires ON event_expirations(expires_at);
    `);
  },
  // 5: per-author write quota. The counter lives in the database so every relay
  // process sharing it enforces one allowance per key, however many
  // connections or addresses that key uses.
  () => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS author_writes (
        pubkey TEXT PRIMARY KEY,
        window_start INTEGER NOT NULL,
        count INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_author_writes_window ON author_writes(window_start);
    `);
  },
];

function migrate(): void {
  const current = db.pragma('user_version', { simple: true }) as number;
  for (let version = current + 1; version <= MIGRATIONS.length; version += 1) {
    db.transaction(() => {
      MIGRATIONS[version - 1]();
      db.pragma(`user_version = ${version}`);
    })();
  }
}

migrate();

// Events written before the size table existed have no row here until this
// runs. The relay calls it in batches after startup so a large backlog is
// converted without blocking traffic; a batch is its own transaction.
const backfillEventSizesStmt = db.prepare(`
  INSERT OR IGNORE INTO event_sizes (event_id, bytes)
  SELECT e.id, length(CAST(e.content AS BLOB)) + length(CAST(e.tags AS BLOB)) + ${FRAME_OVERHEAD_BYTES}
  FROM events e LEFT JOIN event_sizes s ON s.event_id = e.id
  WHERE s.event_id IS NULL
  LIMIT ?
`);

export function backfillEventSizes(batchSize = 200): number {
  return backfillEventSizesStmt.run(batchSize).changes;
}

const insertEvent = db.prepare(`
  INSERT OR IGNORE INTO events (id, pubkey, created_at, kind, tags, content, sig)
  VALUES (@id, @pubkey, @created_at, @kind, @tags, @content, @sig)
`);

const insertEventSize = db.prepare(`
  INSERT OR REPLACE INTO event_sizes (event_id, bytes) VALUES (?, ?)
`);

const insertEventExpiration = db.prepare(`
  INSERT OR REPLACE INTO event_expirations (event_id, expires_at) VALUES (?, ?)
`);

// Events stored before NIP-40 support may already carry an expiration tag.
// They are recorded in rowid batches so the query filter and the prune see
// them. Reading the tags column does not pull the content column that follows
// it, so this scan stays cheap.
const backfillExpirationScan = db.prepare(
  'SELECT rowid AS rid, id, tags FROM events WHERE rowid > ? ORDER BY rowid LIMIT ?'
);

export function backfillEventExpirations(afterRowid: number, batchSize = 200): { processed: number; lastRowid: number } {
  const rows = backfillExpirationScan.all(afterRowid, batchSize) as Array<{ rid: number; id: string; tags: string }>;
  const record = db.transaction(() => {
    for (const row of rows) {
      const expiresAt = expirationOf(JSON.parse(row.tags) as string[][]);
      if (expiresAt !== null) insertEventExpiration.run(row.id, expiresAt);
    }
  });
  record();
  return { processed: rows.length, lastRowid: rows.length ? rows[rows.length - 1].rid : afterRowid };
}

const insertTag = db.prepare(`
  INSERT INTO tags (event_id, name, value) VALUES (?, ?, ?)
`);

// Cache prepared statements so repeated REQ shapes don't recompile SQL. Safe
// with the paged reader below because `.all()` never leaves a cursor open.
// The explicit instantiation keeps the statement type concrete so `.all(...)`
// accepts spread arguments.
type Prepared = ReturnType<typeof db.prepare<unknown[], unknown>>;
const stmtCache = new Map<string, Prepared>();

function prepare(sql: string): Prepared {
  let stmt = stmtCache.get(sql);
  if (!stmt) {
    if (stmtCache.size >= 128) stmtCache.clear();
    stmt = db.prepare(sql);
    stmtCache.set(sql, stmt);
  }
  return stmt;
}

// NIP-01 replaceable events keep only the newest per (kind, pubkey): kinds 0
// and 3, and 10000-19999. Addressable events (30000-39999) keep the newest per
// (kind, pubkey, d). Ties go to the lowest id.
function replacementOf(event: NostrEvent): { kind: number; pubkey: string; d: string | null } | null {
  if (event.kind >= 30000 && event.kind < 40000) {
    const dTag = event.tags.find((tag) => tag[0] === 'd');
    return { kind: event.kind, pubkey: event.pubkey, d: dTag && dTag.length > 1 ? dTag[1] : '' };
  }
  if (event.kind === 0 || event.kind === 3 || (event.kind >= 10000 && event.kind < 20000)) {
    return { kind: event.kind, pubkey: event.pubkey, d: null };
  }
  return null;
}

const findReplaceable = db.prepare(`
  SELECT id, created_at FROM events
  WHERE kind = ? AND pubkey = ? AND id != ?
  ORDER BY created_at DESC, id ASC LIMIT 1
`);

// An addressable event matches by its first d tag; an event without one is the
// empty d address, as in NIP-01.
const findAddressable = db.prepare(`
  SELECT e.id, e.created_at FROM events e
  LEFT JOIN tags t ON t.event_id = e.id AND t.name = 'd'
  WHERE e.kind = ? AND e.pubkey = ? AND e.id != ? AND COALESCE(t.value, '') = ?
  ORDER BY e.created_at DESC, e.id ASC LIMIT 1
`);

const staleReplaceable = db.prepare(`
  SELECT id FROM events
  WHERE kind = ? AND pubkey = ? AND id != ?
    AND (created_at < ? OR (created_at = ? AND id > ?))
`);

const staleAddressable = db.prepare(`
  SELECT DISTINCT e.id FROM events e
  LEFT JOIN tags t ON t.event_id = e.id AND t.name = 'd'
  WHERE e.kind = ? AND e.pubkey = ? AND e.id != ?
    AND (e.created_at < ? OR (e.created_at = ? AND e.id > ?))
    AND COALESCE(t.value, '') = ?
`);

const deleteEventById = db.prepare('DELETE FROM events WHERE id = ?');

export type SaveResult = 'stored' | 'duplicate' | 'stale';

const storeEvent = db.transaction((event: NostrEvent): SaveResult => {
  const tags = JSON.stringify(event.tags);
  const identity = replacementOf(event);
  if (identity) {
    const existing = (identity.d === null
      ? findReplaceable.get(identity.kind, identity.pubkey, event.id)
      : findAddressable.get(identity.kind, identity.pubkey, event.id, identity.d)) as
      | { id: string; created_at: number }
      | undefined;
    if (existing) {
      const incumbentWins =
        existing.created_at > event.created_at ||
        (existing.created_at === event.created_at && existing.id < event.id);
      if (incumbentWins) return 'stale';
    }
  }

  const result = insertEvent.run({
    ...event,
    tags,
  });
  if (result.changes === 0) return 'duplicate';
  // This row, and the stale versions dropped below, changed the count.
  invalidateEventCount();

  // Stored so the paged REQ reader can size a page without reading bodies;
  // must match the SQL backfill above.
  insertEventSize.run(
    event.id,
    Buffer.byteLength(event.content) + Buffer.byteLength(tags) + FRAME_OVERHEAD_BYTES
  );
  const expiresAt = expirationOf(event.tags);
  if (expiresAt !== null) insertEventExpiration.run(event.id, expiresAt);
  for (const tag of event.tags) {
    if (tag.length >= 2 && tag[0].length === 1) {
      insertTag.run(event.id, tag[0], tag[1]);
    }
  }

  // The new version won: drop the older ones (and same-timestamp rows with a
  // higher id) so versions cannot accumulate, including rows written before
  // replacement was implemented.
  if (identity) {
    const rows = (identity.d === null
      ? staleReplaceable.all(identity.kind, identity.pubkey, event.id, event.created_at, event.created_at, event.id)
      : staleAddressable.all(identity.kind, identity.pubkey, event.id, event.created_at, event.created_at, event.id, identity.d)) as Array<{
      id: string;
    }>;
    for (const row of rows) deleteEventById.run(row.id);
  }

  return 'stored';
});

export function saveEvent(event: NostrEvent): SaveResult {
  return storeEvent(event) as SaveResult;
}

// LocaPeer's heartbeat catch-up asks for up to 1000 events in one REQ; a
// lower cap would silently drop the oldest part of an offline gap.
export const MAX_QUERY_LIMIT = 1000;
// Small enough to leave room in the Android inbound queue even for inline media.
export const HISTORY_PAGE_LIMIT = 24;

// NIP-01 allows ids and authors to be full 64-char hex values or prefixes.
// Full-length values use an exact IN lookup (index-friendly); shorter values
// match by prefix. Multiple candidates are OR'd together to match the
// in-memory matcher in relay.ts.
function buildPrefixCondition(column: string, values: string[] | undefined): { sql: string; params: (string | number)[] } | null {
  if (!values?.length) return null;
  const conds: string[] = [];
  const params: (string | number)[] = [];
  const exact = values.filter((v) => v.length === 64);
  if (exact.length) {
    conds.push(`${column} IN (${exact.map(() => '?').join(',')})`);
    params.push(...exact);
  }
  for (const prefix of values.filter((v) => v.length !== 64)) {
    conds.push(`substr(${column}, 1, ${prefix.length}) = ?`);
    params.push(prefix);
  }
  return { sql: `(${conds.join(' OR ')})`, params };
}

// Rows measured per scan window when streaming a REQ result set. This is not a
// page cap: a page keeps taking candidates (reading another window when these
// run out) until the caller's byte budget is spent, so a page of small events
// can hold many more rows than this, and a page of LocaPeer-sized events holds
// only a few. Windows only need to be large enough that filling one budget-sized
// page rarely needs a second query.
//
// Each window is fetched with `.all()` and its statement closed before the page
// is streamed, because better-sqlite3 rejects writes while a cursor is open on
// the same connection -- and the relay must keep accepting EVENTs, REQs and
// CLOSEs on other connections while this one is still streaming.
const SCAN_WINDOW_ROWS = 50;

// Serialized size of a stored event, used for the relay's retained-byte
// accounting. The same size is stored in `event_sizes` (see the migration and
// `saveEvent`), so the reader can size a page without reading event bodies.
export function eventBytes(event: NostrEvent): number {
  let tags = 0;
  for (const tag of event.tags) {
    for (const part of tag) tags += part.length;
  }
  return Buffer.byteLength(event.content) + tags + FRAME_OVERHEAD_BYTES;
}

// A row measured by the sizing scan: its id and sort key plus the bytes it will
// take. Only these survive between pages, so a window of candidates costs a few
// KB per stream instead of holding event bodies.
interface EventCandidate {
  id: string;
  createdAt: number;
  size: number;
}

// Stream a REQ result set page by page, newest first. Each filter keeps its own
// `limit`, and the global MAX_QUERY_LIMIT cap still applies across the union.
// Pages are read with a (created_at, id) keyset cursor so events sharing a
// timestamp are neither skipped nor repeated between pages.
//
// `pageBudget` is consulted before every page and returns the bytes the caller
// can still retain. A page is selected by size rather than by an estimate: the
// scan measures rows and takes the longest run that fits, and only those rows
// are hydrated. That way a mixed filter cannot hand back 50 huge events because
// the previous page happened to be small.
//
// Measuring a row means touching its content, so candidates that do not fit are
// kept in `pending` for the next page rather than being scanned again. Each row's
// body is read once to measure it and once to send it, instead of once per page
// attempt (which was up to ~50x for a page that only fits a few large events).
export function* iterateEventPages(
  filters: Filter[],
  pageBudget: () => number
): Generator<NostrEvent[]> {
  const seen = new Set<string>();

  for (const filter of filters) {
    const cap = filter.locapeer_page ? HISTORY_PAGE_LIMIT : MAX_QUERY_LIMIT;
    const limit = Math.min(filter.limit ?? cap, cap);
    let fetched = 0;
    const before = filter.locapeer_page?.before;
    let cursor = before ? { createdAt: before.created_at, id: before.id } : null;
    // Measured rows that have not been returned yet, in result order.
    let pending: EventCandidate[] = [];

    // Read the next window of candidates, newest first, continuing after the
    // last row already measured. Returns false when the filter is exhausted.
    const fillPending = (): boolean => {
      // Params for the JOIN clauses and the WHERE clause are collected
      // separately because JOINs appear before WHERE in the SQL text, and
      // positional placeholders are bound in that textual order.
      const joinParams: (string | number)[] = [];
      const whereParams: (string | number)[] = [];
      const conditions: string[] = [];

      const idCond = buildPrefixCondition('id', filter.ids);
      if (idCond) {
        conditions.push(idCond.sql);
        whereParams.push(...idCond.params);
      }
      const authorCond = buildPrefixCondition('pubkey', filter.authors);
      if (authorCond) {
        conditions.push(authorCond.sql);
        whereParams.push(...authorCond.params);
      }
      if (filter.kinds?.length) {
        conditions.push(`kind IN (${filter.kinds.map(() => '?').join(',')})`);
        whereParams.push(...filter.kinds);
      }
      if (filter.since != null) {
        conditions.push('created_at >= ?');
        whereParams.push(filter.since);
      }
      if (filter.until != null) {
        conditions.push('created_at <= ?');
        whereParams.push(filter.until);
      }
      // NIP-40: an event whose expiration has passed is not served, even in the
      // window before maintenance deletes it. The side-table lookup is by
      // primary key, so it does not read event bodies.
      conditions.push('NOT EXISTS (SELECT 1 FROM event_expirations x WHERE x.event_id = e.id AND x.expires_at <= ?)');
      whereParams.push(Math.floor(Date.now() / 1000));

      const tagFilters = Object.entries(filter).filter(([k]) => isTagFilterKey(k));
      const tagJoins: string[] = [];
      tagFilters.forEach(([key, vals], i) => {
        const tagName = key.slice(1);
        const alias = `t${i}`;
        const values = vals as string[];
        tagJoins.push(
          `JOIN tags ${alias} ON ${alias}.event_id = e.id AND ${alias}.name = ? AND ${alias}.value IN (${values.map(() => '?').join(',')})`
        );
        joinParams.push(tagName, ...values);
      });

      if (cursor) {
        conditions.push('(created_at < ? OR (created_at = ? AND id < ?))');
        whereParams.push(cursor.createdAt, cursor.createdAt, cursor.id);
      }

      const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
      // Only small columns here: the stored size keeps the scan from reading a
      // single event body, so a page costs one read of the rows it actually
      // sends (in the hydrate query below) instead of one to measure and one to
      // send them.
      const sql = `SELECT e.id, e.created_at, s.bytes AS size_bytes
        FROM events e LEFT JOIN event_sizes s ON s.event_id = e.id ${tagJoins.join(' ')} ${where}
        ORDER BY e.created_at DESC, e.id DESC LIMIT ?`;
      const params = [...joinParams, ...whereParams, Math.min(SCAN_WINDOW_ROWS, limit - fetched)];
      const rows = prepare(sql).all(...params) as {
        id: string;
        created_at: number;
        size_bytes: number | null;
      }[];
      if (!rows.length) return false;

      cursor = { createdAt: rows[rows.length - 1].created_at, id: rows[rows.length - 1].id };
      // An event whose tag appears twice with a value the filter matches (or an
      // event matching two values of one filter) is returned once per matching
      // tag row by the JOIN, so the window is deduped by id. Without this the
      // same event is hydrated twice and sent twice on one subscription, which
      // NIP-01 does not allow.
      const windowIds = new Set<string>();
      pending = [];
      for (const row of rows) {
        if (seen.has(row.id) || windowIds.has(row.id)) continue;
        windowIds.add(row.id);
        pending.push({
          id: row.id,
          createdAt: row.created_at,
          // Events written before the size table existed have no row there
          // until the backfill reaches them; treat them as the largest possible
          // frame so the page budget still holds.
          size: row.size_bytes ?? UNKNOWN_EVENT_BYTES,
        });
      }
      return true;
    };

    while (fetched < limit && seen.size < MAX_QUERY_LIMIT) {
      // Take candidates until the caller's byte budget is spent, reading another
      // window when the cached ones run out so pages are not cut short at window
      // boundaries. At least one row always goes in, so a single event larger
      // than the remaining budget still makes progress.
      const budget = Math.max(1, Math.floor(pageBudget()));
      const picked: EventCandidate[] = [];
      let used = 0;
      while (fetched < limit) {
        if (!pending.length) {
          if (!fillPending()) break;
          if (!pending.length) continue; // the whole window was already returned
        }
        const candidate = pending[0];
        if (picked.length > 0 && used + candidate.size > budget) break;
        pending.shift();
        picked.push(candidate);
        used += candidate.size;
        fetched += 1;
      }
      if (!picked.length) break;

      const ids = picked.map((candidate) => candidate.id);
      const hydrated = prepare(
        `SELECT * FROM events WHERE id IN (${ids.map(() => '?').join(',')})`
      ).all(...ids) as (Omit<NostrEvent, 'tags'> & { tags: string })[];
      const byId = new Map(hydrated.map((row) => [row.id, row]));

      const page: NostrEvent[] = [];
      for (const id of ids) {
        const row = byId.get(id);
        if (!row) continue; // deleted by a NIP-09 event between the two reads
        const event = { ...row, tags: JSON.parse(row.tags) };
        seen.add(id);
        page.push(event);
        if (seen.size >= MAX_QUERY_LIMIT) break;
      }
      if (page.length) yield page;
      if (seen.size >= MAX_QUERY_LIMIT) return;
    }
  }
}

// ---------------------------------------------------------------------------
// NIP-09 event deletion
//
// A kind-5 event deletes the events its "e" tags reference and the addresses
// its "a" tags reference, but only those signed by the same pubkey. The kind-5
// event itself is kept (LocaPeer replays deletions to devices that were offline
// when they were sent), a deleted event re-published later is refused, and a
// deletion request against another deletion request has no effect.
// ---------------------------------------------------------------------------

export const DELETION_KIND = 5;

const deleteReferencedEvent = db.prepare(
  `DELETE FROM events WHERE id = ? AND pubkey = ? AND kind != ${DELETION_KIND}`
);
// NIP-09: an "a" tag covers every version of the address up to the deletion
// request's own created_at, so a newer version can be published afterwards. A
// kind without addresses (0 and 3, and 10000-39999, have them; nothing else
// does) is passed a null identifier and matches no d tag at all.
const deleteReferencedAddress = db.prepare(`
  DELETE FROM events WHERE id IN (
    SELECT e.id FROM events e
    LEFT JOIN tags t ON t.event_id = e.id AND t.name = 'd'
    WHERE e.kind = ? AND e.pubkey = ? AND e.created_at <= ? AND e.kind != ${DELETION_KIND}
      AND (? IS NULL OR COALESCE(t.value, '') = ?)
  )
`);
const eventExistsStmt = db.prepare('SELECT 1 FROM events WHERE id = ?');
const deletionExists = db.prepare(`
  SELECT 1 FROM tags t JOIN events e ON e.id = t.event_id
  WHERE t.name = 'e' AND t.value = ? AND e.kind = ${DELETION_KIND} AND e.pubkey = ?
  LIMIT 1
`);
// The address in the tag names its own pubkey, so matching the value already
// proves the address belongs to the deleting author; created_at bounds which
// versions of it count.
const addressDeletionExists = db.prepare(`
  SELECT 1 FROM tags t JOIN events e ON e.id = t.event_id
  WHERE t.name = 'a' AND t.value = ? AND e.kind = ${DELETION_KIND} AND e.pubkey = ?
    AND e.created_at >= ?
  LIMIT 1
`);

// Only these kinds have an address: 0 and 3 and 10000-19999 keep one version
// per author, 30000-39999 one per author and d tag. An "a" tag naming any other
// kind must not be read as "every event of that kind".
function isReplaceableKind(kind: number): boolean {
  return kind === 0 || kind === 3 || (kind >= 10000 && kind < 20000) || (kind >= 30000 && kind < 40000);
}

const ADDRESSABLE_MIN = 30000;
const ADDRESSABLE_MAX = 40000;

// Parse a NIP-01 address, "<kind>:<pubkey>:<d-identifier>". The d identifier is
// an arbitrary string and may itself contain colons, so only the first two are
// separators.
function parseAddress(value: string): { kind: number; pubkey: string; d: string } | null {
  const first = value.indexOf(':');
  const second = value.indexOf(':', first + 1);
  if (first <= 0 || second < 0) return null;
  const kind = Number(value.slice(0, first));
  const pubkey = value.slice(first + 1, second);
  if (!Number.isInteger(kind) || kind < 0 || pubkey.length !== 64) return null;
  return { kind, pubkey, d: value.slice(second + 1) };
}

// The address a stored event answers to, or null for kinds that have none.
function addressOf(event: NostrEvent): string | null {
  const identity = replacementOf(event);
  if (!identity) return null;
  return `${identity.kind}:${identity.pubkey}:${identity.d ?? ''}`;
}

export const applyDeletion = db.transaction((event: NostrEvent): number => {
  let deleted = 0;
  for (const tag of event.tags) {
    if (tag[0] === 'e' && typeof tag[1] === 'string') {
      deleted += deleteReferencedEvent.run(tag[1], event.pubkey).changes;
    } else if (tag[0] === 'a' && typeof tag[1] === 'string') {
      const address = parseAddress(tag[1]);
      // An author may only retract their own addresses, and only replaceable
      // ones: "a" is not a way to wipe every event of an arbitrary kind.
      if (!address || address.pubkey !== event.pubkey || !isReplaceableKind(address.kind)) continue;
      const d = address.kind >= ADDRESSABLE_MIN && address.kind < ADDRESSABLE_MAX ? address.d : null;
      deleted += deleteReferencedAddress.run(address.kind, address.pubkey, event.created_at, d, d).changes;
    }
  }
  if (deleted > 0) invalidateEventCount();
  return deleted;
}) as (event: NostrEvent) => number;

export function isDeleted(event: NostrEvent): boolean {
  if (event.kind === DELETION_KIND) return false;
  if (deletionExists.get(event.id, event.pubkey) != null) return true;
  const address = addressOf(event);
  if (address === null) return false;
  return addressDeletionExists.get(address, event.pubkey, event.created_at) != null;
}

export function eventExists(id: string): boolean {
  return eventExistsStmt.get(id) != null;
}

// ---------------------------------------------------------------------------
// Global connection leases
//
// Multiple relay processes sharing the same database coordinate a total
// connection cap through a lease table (SQLite WAL mode is multi-process
// safe). Each connection holds a row with an expiry; rows left behind by a
// crashed process expire naturally and are purged on the next acquire.
// ---------------------------------------------------------------------------

const connLeaseInsert = db.prepare(`
  INSERT OR REPLACE INTO conn_leases (token, pid, ip, expires_at)
  VALUES (?, ?, ?, ?)
`);
const connLeasePurge = db.prepare('DELETE FROM conn_leases WHERE expires_at <= ?');
const connLeaseCount = db.prepare('SELECT COUNT(*) AS n FROM conn_leases WHERE expires_at > ?');
const connLeaseCountByIp = db.prepare('SELECT COUNT(*) AS n FROM conn_leases WHERE ip = ? AND expires_at > ?');
const connLeaseRemove = db.prepare('DELETE FROM conn_leases WHERE token = ?');
const connLeaseRenew = db.prepare('UPDATE conn_leases SET expires_at = ? WHERE token = ?');
const connLeaseCountAllByIp = db.prepare(
  'SELECT ip, COUNT(*) AS n FROM conn_leases WHERE expires_at > ? GROUP BY ip'
);

// A relay process records its live buffer totals here every second, so every
// process sharing the database can add the others' gauges to its own. Rows
// older than PROCESS_STATS_STALE_MS are ignored and pruned.
const PROCESS_STATS_STALE_MS = 10_000;

const processStatsUpsert = db.prepare(`
  INSERT INTO relay_processes (process_id, pid, updated_at, send_bytes, req_bytes)
  VALUES (?, ?, ?, ?, ?)
  ON CONFLICT(process_id) DO UPDATE SET
    pid = excluded.pid,
    updated_at = excluded.updated_at,
    send_bytes = excluded.send_bytes,
    req_bytes = excluded.req_bytes
`);
const processStatsPrune = db.prepare('DELETE FROM relay_processes WHERE updated_at < ?');
const processStatsSum = db.prepare(`
  SELECT COALESCE(SUM(send_bytes), 0) AS sendBytes, COALESCE(SUM(req_bytes), 0) AS reqBytes
  FROM relay_processes WHERE process_id != ? AND updated_at > ?
`);
const processStatsCountOthers = db.prepare(
  'SELECT COUNT(*) AS n FROM relay_processes WHERE process_id != ? AND updated_at > ?'
);

const metaGet = db.prepare('SELECT value FROM relay_meta WHERE key = ?');
const metaSet = db.prepare(`
  INSERT INTO relay_meta (key, value) VALUES (?, ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value
`);
const CONNECTION_PEAK_KEY = 'max_connections';

const ipStateGet = db.prepare('SELECT tokens, last_refill FROM ip_state WHERE ip = ?');
const ipStateUpsert = db.prepare(`
  INSERT INTO ip_state (ip, tokens, last_refill) VALUES (?, ?, ?)
  ON CONFLICT(ip) DO UPDATE SET tokens = excluded.tokens, last_refill = excluded.last_refill
`);
const ipStatePrune = db.prepare('DELETE FROM ip_state WHERE last_refill < ?');

export type LeaseAcquireResult = 'ok' | 'max-connections' | 'max-per-ip';

export interface LeaseRequest {
  token: string;
  pid: number;
  ip: string;
  ttlMs: number;
  maxConnections: number;
  maxConnectionsPerIp: number;
}

// Runs in a write transaction so concurrent processes see a consistent count.
// Enforces both the global cap and the per-IP concurrent cap in one atomic
// step; per-IP counts come from live (unexpired) leases, so a crashed
// process's connections stop counting once their leases expire.
export function acquireConnectionLease(req: LeaseRequest): LeaseAcquireResult {
  return db.transaction(() => {
    const now = Date.now();
    connLeasePurge.run(now);
    const total = (connLeaseCount.get(now) as { n: number }).n;
    if (total >= req.maxConnections) return 'max-connections';
    const byIp = (connLeaseCountByIp.get(req.ip, now) as { n: number }).n;
    if (byIp >= req.maxConnectionsPerIp) return 'max-per-ip';
    connLeaseInsert.run(req.token, req.pid, req.ip, now + req.ttlMs);
    // The peak is shared, so every process reports the same fleet-wide number
    // rather than only its own connections.
    const peak = getSharedMaxConnections();
    if (total + 1 > peak) metaSet.run(CONNECTION_PEAK_KEY, String(total + 1));
    return 'ok';
  })();
}

export function renewConnectionLease(token: string, ttlMs: number): void {
  connLeaseRenew.run(Date.now() + ttlMs, token);
}

export function releaseConnectionLease(token: string): void {
  connLeaseRemove.run(token);
}

// Live connections across every process sharing the database, from the same
// lease rows that enforce the global cap.
export function countLiveConnections(): number {
  return (connLeaseCount.get(Date.now()) as { n: number }).n;
}

export function countLiveConnectionsByIp(): Record<string, number> {
  const out: Record<string, number> = {};
  for (const row of connLeaseCountAllByIp.all(Date.now()) as Array<{ ip: string; n: number }>) {
    out[row.ip] = row.n;
  }
  return out;
}

// The expiration backfill scans every stored event, so the database records
// that the one-time scan finished; later starts skip it.
const EXPIRATION_BACKFILL_KEY = 'expiration_backfill_done';

export function isExpirationBackfillDone(): boolean {
  const row = metaGet.get(EXPIRATION_BACKFILL_KEY) as { value: string } | undefined;
  return row?.value === '1';
}

export function markExpirationBackfillDone(): void {
  metaSet.run(EXPIRATION_BACKFILL_KEY, '1');
}

// The size backfill is the same one-time scan: on an already converted database
// it would otherwise walk the whole events table on every restart.
const SIZE_BACKFILL_KEY = 'event_size_backfill_done';

export function isSizeBackfillDone(): boolean {
  const row = metaGet.get(SIZE_BACKFILL_KEY) as { value: string } | undefined;
  return row?.value === '1';
}

export function markSizeBackfillDone(): void {
  metaSet.run(SIZE_BACKFILL_KEY, '1');
}

export function getSharedMaxConnections(): number {
  const row = metaGet.get(CONNECTION_PEAK_KEY) as { value: string } | undefined;
  if (!row) return 0;
  const peak = parseInt(row.value, 10);
  return Number.isFinite(peak) && peak > 0 ? peak : 0;
}

// Prepare this process's row and start a fresh peak if no other process is
// publishing. Joining running peers keeps their peak instead of resetting it.
export function initProcessStats(processId: string): void {
  const now = Date.now();
  db.transaction(() => {
    processStatsPrune.run(now - PROCESS_STATS_STALE_MS);
    const others = (processStatsCountOthers.get(processId, now - PROCESS_STATS_STALE_MS) as { n: number }).n;
    if (others === 0) metaSet.run(CONNECTION_PEAK_KEY, '0');
    processStatsUpsert.run(processId, process.pid, now, 0, 0);
  })();
}

export function recordProcessStats(processId: string, sendBytes: number, reqBytes: number): void {
  const now = Date.now();
  db.transaction(() => {
    processStatsUpsert.run(processId, process.pid, now, sendBytes, reqBytes);
    processStatsPrune.run(now - PROCESS_STATS_STALE_MS);
  })();
}

// Buffer totals published by the other relay processes sharing the database.
// The caller adds its own live values, so its own gauges stay instant.
export function getOtherProcessStats(processId: string): { sendBytes: number; reqBytes: number } {
  const row = processStatsSum.get(processId, Date.now() - PROCESS_STATS_STALE_MS) as {
    sendBytes: number;
    reqBytes: number;
  };
  return { sendBytes: row.sendBytes, reqBytes: row.reqBytes };
}

// Cross-process per-IP token bucket for connection attempts. The bucket state
// lives in the shared database, so all relay processes throttle the same
// address together. A token is consumed per accepted attempt (attempts that
// fail the concurrent/global caps still burn a token).
export function tryAcquireIpRate(ip: string, rate: number, burst: number): boolean {
  return db.transaction(() => {
    const now = Date.now();
    const row = ipStateGet.get(ip) as { tokens: number; last_refill: number } | undefined;
    const tokens = row
      ? Math.min(burst, row.tokens + ((now - row.last_refill) / 1000) * rate)
      : burst;
    if (tokens < 1) {
      // Persist the refilled-but-still-empty bucket so a throttled IP stays
      // throttled across processes.
      ipStateUpsert.run(ip, tokens, now);
      return false;
    }
    ipStateUpsert.run(ip, tokens - 1, now);
    return true;
  })();
}

// Drop state for IPs that have been idle long enough that their bucket would
// have refilled to full anyway; keeps the table bounded.
export function pruneIpState(olderThan: number): void {
  ipStatePrune.run(olderThan);
}

// ---------------------------------------------------------------------------
// Per-author write quota
//
// A fixed window per author key, stored in the database so every process
// sharing it enforces one allowance, however many connections or addresses a
// key uses. The check and the increment are a single statement, so two
// processes cannot both spend the same remaining allowance.
// ---------------------------------------------------------------------------

const authorWriteBump = db.prepare(`
  INSERT INTO author_writes (pubkey, window_start, count) VALUES (?, ?, 1)
  ON CONFLICT(pubkey) DO UPDATE SET
    count = CASE
      WHEN author_writes.window_start = excluded.window_start THEN author_writes.count + 1
      ELSE 1
    END,
    window_start = excluded.window_start
  RETURNING count
`);

const authorWritesPrune = db.prepare('DELETE FROM author_writes WHERE window_start < ?');

export function tryAcquireAuthorWrite(
  pubkey: string,
  limit: number,
  windowSeconds: number,
  nowMs = Date.now()
): boolean {
  const windowStart = Math.floor(nowMs / 1000 / windowSeconds) * windowSeconds;
  const row = authorWriteBump.get(pubkey, windowStart) as { count: number } | undefined;
  return (row?.count ?? 0) <= limit;
}

// A window older than any configured window length can no longer affect a
// quota, so its row is safe to drop.
export function pruneAuthorWrites(olderThan: number): void {
  authorWritesPrune.run(olderThan);
}

// ---------------------------------------------------------------------------
// Admin settings
//
// Key/value settings editable through the admin panel. The relay seeds each
// key from its environment variable (for backwards compatibility), then the
// database overrides it once a value is changed through the admin API.
// ---------------------------------------------------------------------------

const settingGet = db.prepare('SELECT value FROM settings WHERE key = ?');
const settingSet = db.prepare(`
  INSERT INTO settings (key, value) VALUES (?, ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value
`);
const settingAll = db.prepare('SELECT key, value FROM settings');
const eventCount = db.prepare('SELECT COUNT(*) AS n FROM events');

export function getSettingValue(key: string): string | undefined {
  const row = settingGet.get(key) as { value: string } | undefined;
  return row?.value;
}

export function setSettingValue(key: string, value: string): void {
  settingSet.run(key, value);
}

// Run `fn` inside one write transaction. Used where several settings have to
// land together: an admin account's username and hash must never be written
// apart, or a crash between them leaves the panel half-configured.
export function runInTransaction<T>(fn: () => T): T {
  return db.transaction(fn)();
}

export function getSettingsRows(): Array<[string, string]> {
  return (settingAll.all() as Array<{ key: string; value: string }>).map((r) => [r.key, r.value]);
}

// Stats helpers for the admin panel.
//
// COUNT(*) walks the whole events table and the panel asks for it up to four
// times a second (every SSE stats frame, plus /metrics and /api/health), so the
// result is cached until the table changes: this process's own writes drop the
// cache, and PRAGMA data_version changes whenever another connection sharing the
// database commits. The count therefore stays exact; only the redundant scans
// are skipped.
let eventCountCache: { dataVersion: number; value: number } | null = null;

export function invalidateEventCount(): void {
  eventCountCache = null;
}

export function countEvents(): number {
  const dataVersion = db.pragma('data_version', { simple: true }) as number;
  if (eventCountCache !== null && eventCountCache.dataVersion === dataVersion) {
    return eventCountCache.value;
  }
  const value = (eventCount.get() as { n: number }).n;
  eventCountCache = { dataVersion, value };
  return value;
}

export function getDbSizeBytes(): number {
  try {
    return fs.statSync(DB_PATH).size;
  } catch {
    return 0;
  }
}

export interface DbSpaceStats {
  pageSize: number;
  pageCount: number;
  freePages: number;
  // Bytes held in free pages: what a VACUUM would return to the filesystem.
  freeBytes: number;
}

export function getDbSpaceStats(): DbSpaceStats {
  const pageSize = db.pragma('page_size', { simple: true }) as number;
  const pageCount = db.pragma('page_count', { simple: true }) as number;
  const freePages = db.pragma('freelist_count', { simple: true }) as number;
  return { pageSize, pageCount, freePages, freeBytes: freePages * pageSize };
}

// Fold the write-ahead log back into the database file and truncate it, so
// space freed by a prune shows up on disk instead of sitting in the WAL.
// TRUNCATE waits for readers, so fail fast rather than stalling the event loop
// for the connection's busy timeout; the next maintenance run retries.
export function checkpointWal(): void {
  const busyTimeout = db.pragma('busy_timeout', { simple: true }) as number;
  db.pragma('busy_timeout = 0');
  try {
    db.pragma('wal_checkpoint(TRUNCATE)');
  } finally {
    db.pragma(`busy_timeout = ${busyTimeout}`);
  }
}

// Free at most `maxPages` pages, returning how many went and how many are
// still reclaimable. Each call is one short statement, so the caller can
// interleave batches with request handling instead of running a full VACUUM.
export function reclaimFreePages(maxPages: number): { reclaimedPages: number; remainingPages: number } {
  const freeBefore = db.pragma('freelist_count', { simple: true }) as number;
  if (freeBefore === 0) return { reclaimedPages: 0, remainingPages: 0 };
  // A database that has not been converted to incremental auto-vacuum cannot
  // reclaim pages in place; the conversion happens when the relay opens it.
  if ((db.pragma('auto_vacuum', { simple: true }) as number) !== 2) {
    return { reclaimedPages: 0, remainingPages: freeBefore };
  }
  // Another relay process can hold the database; fail fast and retry on the
  // next maintenance run instead of stalling the event loop on a busy lock.
  const busyTimeout = db.pragma('busy_timeout', { simple: true }) as number;
  db.pragma('busy_timeout = 0');
  try {
    db.pragma(`incremental_vacuum(${Math.min(maxPages, freeBefore)})`);
  } finally {
    db.pragma(`busy_timeout = ${busyTimeout}`);
  }
  const freeAfter = db.pragma('freelist_count', { simple: true }) as number;
  const pageSize = db.pragma('page_size', { simple: true }) as number;
  const reclaimedPages = Math.max(0, freeBefore - freeAfter);
  reclaimedBytes += reclaimedPages * pageSize;
  return { reclaimedPages, remainingPages: freeAfter };
}

// ---------------------------------------------------------------------------
// Event retention pruning
// ---------------------------------------------------------------------------

// Deletes at most `limit` events older than `cutoff` (unix seconds) and
// returns how many went. Callers loop in batches, yielding between them, so
// a large backlog never blocks the event loop in one long statement.
// NIP-09 deletions are exempt from retention: the kind-5 event is the relay's
// record that an event was deleted (LocaPeer replays it to devices that were
// offline), so pruning it would let the deleted event be republished once its
// row was gone.
const deleteOldEventsBatch = db.prepare(`
  DELETE FROM events WHERE id IN (
    SELECT id FROM events WHERE created_at < ? AND kind != ${DELETION_KIND} LIMIT ?
  )
`);

export function pruneOldEventsBatch(cutoff: number, limit: number): number {
  const deleted = deleteOldEventsBatch.run(cutoff, limit).changes;
  if (deleted > 0) invalidateEventCount();
  return deleted;
}

// Deletes at most `limit` events whose NIP-40 expiration has passed and
// returns how many went. Expiration applies regardless of RETENTION_DAYS; the
// cascade removes each event's size, expiration and tags rows.
const deleteExpiredEventsBatch = db.prepare(`
  DELETE FROM events WHERE id IN (
    SELECT event_id FROM event_expirations WHERE expires_at <= ? LIMIT ?
  )
`);

export function pruneExpiredEventsBatch(now: number, limit: number): number {
  const deleted = deleteExpiredEventsBatch.run(now, limit).changes;
  if (deleted > 0) invalidateEventCount();
  return deleted;
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

const insertAudit = db.prepare(
  'INSERT INTO audit_log (ts, action, ip, detail) VALUES (?, ?, ?, ?)'
);
const recentAudit = db.prepare(
  'SELECT ts, action, ip, detail FROM audit_log ORDER BY id DESC LIMIT ?'
);
const pruneAudit = db.prepare('DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT 1000)');

// The prune is a scan of the whole table, so it runs once every few inserts
// instead of on every row; the table can hold at most 1000 + PRUNE_EVERY - 1
// entries. Every admin request writes here, so per-row pruning would cost a
// statement (and a WAL page) per request.
const AUDIT_PRUNE_EVERY = 32;
let auditInsertsSincePrune = 0;

export function auditLog(action: string, ip: string | null, detail: string | null): void {
  insertAudit.run(Math.floor(Date.now() / 1000), action, ip, detail);
  auditInsertsSincePrune += 1;
  if (auditInsertsSincePrune >= AUDIT_PRUNE_EVERY) {
    auditInsertsSincePrune = 0;
    pruneAudit.run();
  }
}

export function getAuditLog(limit: number = 100): Array<{ ts: number; action: string; ip: string | null; detail: string | null }> {
  // A missing or malformed ?limit (e.g. NaN) falls back to the default
  // instead of binding NaN, which SQLite treats as an unlimited LIMIT.
  const rows = Number.isInteger(limit) && limit > 0 ? Math.min(limit, 500) : 100;
  return recentAudit.all(rows) as Array<{ ts: number; action: string; ip: string | null; detail: string | null }>;
}


// ---------------------------------------------------------------------------
// IP bans
//
// Bans live in the shared database so every relay process (and a restart)
// honours them. Expired rows are kept for BAN_MEMORY_MS so a repeat offender
// gets a longer ban; a manual unban deletes the row and resets that history.
// ---------------------------------------------------------------------------

const BAN_MEMORY_MS = 7 * 24 * 60 * 60_000;

export interface BanRow {
  ip: string;
  reason: string;
  strikes: number;
  banCount: number;
  bannedAt: number;
  expiresAt: number;
}

const banGet = db.prepare('SELECT ban_count, expires_at FROM bans WHERE ip = ?');
const banUpsert = db.prepare(`
  INSERT INTO bans (ip, reason, strikes, ban_count, banned_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)
  ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, strikes = excluded.strikes,
    ban_count = excluded.ban_count, banned_at = excluded.banned_at, expires_at = excluded.expires_at
`);
const banActive = db.prepare('SELECT 1 FROM bans WHERE ip = ? AND expires_at > ?');
const banListActive = db.prepare(`
  SELECT ip, reason, strikes, ban_count AS banCount, banned_at AS bannedAt, expires_at AS expiresAt
  FROM bans WHERE expires_at > ? ORDER BY banned_at DESC
`);
const banCountActive = db.prepare('SELECT COUNT(*) AS n FROM bans WHERE expires_at > ?');
const banDelete = db.prepare('DELETE FROM bans WHERE ip = ?');
const banPrune = db.prepare('DELETE FROM bans WHERE expires_at <= ?');

// Ban (or re-ban) an IP. Each ban within BAN_MEMORY_MS of the previous one
// doubles the duration, capped at maxMs. Returns the stored row.
export const banIp = db.transaction(
  (ip: string, reason: string, strikes: number, baseMs: number, maxMs: number): BanRow => {
    const now = Date.now();
    const prev = banGet.get(ip) as { ban_count: number; expires_at: number } | undefined;
    const banCount = prev && prev.expires_at > now - BAN_MEMORY_MS ? prev.ban_count + 1 : 1;
    const duration = Math.min(baseMs * 2 ** (banCount - 1), Math.max(baseMs, maxMs));
    const expiresAt = now + duration;
    banUpsert.run(ip, reason, strikes, banCount, now, expiresAt);
    return { ip, reason, strikes, banCount, bannedAt: now, expiresAt };
  }
) as (ip: string, reason: string, strikes: number, baseMs: number, maxMs: number) => BanRow;

export function isIpBanned(ip: string): boolean {
  return banActive.get(ip, Date.now()) != null;
}

export function listActiveBans(): BanRow[] {
  return banListActive.all(Date.now()) as BanRow[];
}

export function countActiveBans(): number {
  return (banCountActive.get(Date.now()) as { n: number }).n;
}

export function unbanIp(ip: string): boolean {
  return banDelete.run(ip).changes > 0;
}

export function pruneBans(): void {
  banPrune.run(Date.now() - BAN_MEMORY_MS);
}
