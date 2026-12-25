'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { createHash, randomBytes } = require('node:crypto');
const Database = require('better-sqlite3');

const { TMP_DIR, makeEvent, startRelay, connect, connectUntilWelcome, wait, waitFor, noticesOf } = require('./helpers');
const { nextAdminPort, setupAdmin } = require('./admin-helpers');

// A relay left behind by an earlier run on one of the fixed test ports would
// accept the connections and answer for a different database. Prove the ports
// are free before spawning anything.
function assertPortFree(port) {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.unref();
    probe.once('error', (err) => {
      reject(new Error(`port ${port} is already in use (${err.code}) - a relay from an earlier run?`));
    });
    probe.listen(port, '127.0.0.1', () => probe.close(() => resolve()));
  });
}

// Attach a relay's own diagnostics to a failed assertion: a refused connection
// or a lease error is otherwise invisible from the metric alone.
const stderrOf = (label, relay) =>
  `\n--- ${label} stderr ---\n${(relay.stderr || '').trim() || '(nothing logged)'}`;

test('an older database is migrated and gets stored event sizes', async (t) => {
  const adminPort = nextAdminPort();
  const dbPath = path.join(TMP_DIR, `legacy-${process.pid}-${Date.now()}.db`);
  fs.mkdirSync(TMP_DIR, { recursive: true });

  // A database as written by the previous release: no event_sizes table and no
  // schema version.
  const legacyEvents = [
    makeEvent({ content: 'legacy one' }),
    makeEvent({ content: 'legacy two with more text' }),
  ];
  const legacy = new Database(dbPath);
  legacy.exec(`
    CREATE TABLE events (
      id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, created_at INTEGER NOT NULL,
      kind INTEGER NOT NULL, tags TEXT NOT NULL, content TEXT NOT NULL, sig TEXT NOT NULL
    );
    CREATE TABLE tags (
      event_id TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL,
      FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
    );
    CREATE TABLE conn_leases (token TEXT PRIMARY KEY, pid INTEGER NOT NULL, ip TEXT NOT NULL, expires_at INTEGER NOT NULL);
    CREATE TABLE ip_state (ip TEXT PRIMARY KEY, tokens REAL NOT NULL, last_refill INTEGER NOT NULL);
    CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, action TEXT NOT NULL, ip TEXT, detail TEXT);
    CREATE TABLE bans (ip TEXT PRIMARY KEY, reason TEXT NOT NULL, strikes INTEGER NOT NULL, ban_count INTEGER NOT NULL, banned_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
  `);
  const insertLegacy = legacy.prepare(
    'INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES (?, ?, ?, ?, ?, ?, ?)'
  );
  for (const e of legacyEvents) {
    insertLegacy.run(e.id, e.pubkey, e.created_at, e.kind, JSON.stringify(e.tags), e.content, e.sig);
  }
  legacy.close();

  const relay = await startRelay({ ADMIN_PORT: String(adminPort) }, { dbPath });
  t.after(() => relay.kill());

  // The upgraded relay serves the pre-existing events.
  const client = await connect();
  client.ws.send(JSON.stringify(['REQ', 'legacy', { kinds: [1], limit: 10 }]));
  const gotEose = await waitFor(
    () => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'legacy'),
    5000
  );
  assert.equal(gotEose, true, 'expected the migrated database to serve REQs');
  const returned = client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'legacy');
  assert.equal(returned.length, legacyEvents.length, 'expected the pre-existing events to be returned');

  // The schema was versioned and the background backfill recorded every size.
  const check = new Database(dbPath, { readonly: true });
  const version = check.pragma('user_version', { simple: true });
  assert.ok(version >= 2, `expected schema version 2 or later, saw ${version}`);
  const sized = await waitFor(() => {
    const rows = check.prepare('SELECT bytes FROM event_sizes').all();
    return rows.length === legacyEvents.length && rows.every((row) => row.bytes > 0);
  }, 5000);
  assert.equal(sized, true, 'expected the background backfill to record event sizes');
  for (const event of legacyEvents) {
    const row = check.prepare('SELECT bytes FROM event_sizes WHERE event_id = ?').get(event.id);
    assert.ok(
      row.bytes >= Buffer.byteLength(event.content),
      'expected the stored size to cover the event content'
    );
  }
  check.close();

  // New writes carry the size from the start.
  const fresh = makeEvent({ content: 'written after the upgrade' });
  client.ws.send(JSON.stringify(['EVENT', fresh]));
  const storedFresh = await waitFor(
    () => client.messages.some((m) => m[0] === 'OK' && m[1] === fresh.id && m[2] === true),
    5000
  );
  assert.equal(storedFresh, true, 'expected writes to work after the migration');

  const checkFresh = new Database(dbPath, { readonly: true });
  const freshRow = checkFresh.prepare('SELECT bytes FROM event_sizes WHERE event_id = ?').get(fresh.id);
  assert.ok(freshRow && freshRow.bytes > 0, 'expected new events to be stored with their size');
  checkFresh.close();

  client.ws.close();
});

test('the size backfill runs once and is skipped on later starts', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `size-backfill-${process.pid}-${Date.now()}.db`);

  const first = await startRelay({}, { dbPath, keepDbFiles: true });
  t.after(() => first.kill());
  let event;
  {
    const client = await connect();
    event = makeEvent({ content: 'sized on the first start' });
    client.ws.send(JSON.stringify(['EVENT', event]));
    const stored = await waitFor(
      () => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id && m[2] === true),
      5000
    );
    assert.equal(stored, true, 'expected the event to be stored');
    client.ws.close();
  }

  // The completed pass is recorded, so later starts skip the scan.
  const marker = await waitFor(() => {
    const db = new Database(dbPath, { readonly: true });
    try {
      return db.prepare("SELECT value FROM relay_meta WHERE key = 'event_size_backfill_done'").get()?.value === '1';
    } finally {
      db.close();
    }
  }, 5000);
  assert.equal(marker, true, 'expected the completed backfill to be recorded');
  await first.kill(); // keepDbFiles keeps the database for the restart

  // Drop one size row, as a database written before the size table would have.
  {
    const db = new Database(dbPath);
    db.prepare('DELETE FROM event_sizes WHERE event_id = ?').run(event.id);
    db.close();
  }

  const restarted = await startRelay({}, { dbPath, keepDbFiles: true });
  t.after(async () => {
    await restarted.kill();
    for (const file of [dbPath, dbPath + '-wal', dbPath + '-shm']) {
      fs.rmSync(file, { force: true });
    }
  });

  // Give a backfill pass ample time to run if the marker were ignored.
  await wait(1500);
  const check = new Database(dbPath, { readonly: true });
  const row = check.prepare('SELECT bytes FROM event_sizes WHERE event_id = ?').get(event.id);
  check.close();
  assert.equal(row, undefined, 'a restart must not rescan the events table');

  // The event is still served: a missing size row is treated as the largest
  // possible frame, not as a reason to drop the event.
  const client = await connect();
  client.ws.send(JSON.stringify(['REQ', 'sizecheck', { ids: [event.id] }]));
  const eose = await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'sizecheck'), 5000);
  assert.equal(eose, true, 'expected the REQ to finish');
  const returned = client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'sizecheck');
  assert.equal(returned.length, 1, 'expected the event to be served without a size row');
  client.ws.close();
});


// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

test('retention prunes a large backlog on an old database without blocking the relay', { timeout: 90000 }, async (t) => {
  const Database = require('better-sqlite3');
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `retention-${process.pid}-${Date.now()}.db`);

  // A database as created by older versions: no idx_tags_event index, and a
  // large backlog of events far past the retention window.
  const pre = new Database(dbPath);
  pre.exec(`
    CREATE TABLE events (id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, created_at INTEGER NOT NULL,
      kind INTEGER NOT NULL, tags TEXT NOT NULL, content TEXT NOT NULL, sig TEXT NOT NULL);
    CREATE INDEX idx_created_at ON events(created_at);
    CREATE TABLE tags (event_id TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL,
      FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE);
    CREATE INDEX idx_tags ON tags(name, value);
  `);
  const insE = pre.prepare('INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?)');
  const insT = pre.prepare('INSERT INTO tags VALUES (?, ?, ?)');
  const OLD = 30000;
  const old = Math.floor(Date.now() / 1000) - 60 * 86400;
  pre.transaction(() => {
    for (let i = 0; i < OLD; i++) {
      const id = createHash('sha256').update('old' + i).digest('hex');
      insE.run(id, 'a'.repeat(64), old, 1040, '[["p","b"]]', 'x', 'c'.repeat(128));
      insT.run(id, 'p', 'b'.repeat(64));
    }
  })();
  pre.close();

  const relay = await startRelay({ RETENTION_DAYS: '30' }, { dbPath });
  t.after(() => relay.kill());

  // The first retention run starts on the first 20 s heartbeat. Keep probing
  // the relay throughout: every REQ must be answered promptly.
  const client = await connect();
  let worst = 0;
  const deadline = Date.now() + 26000;
  for (let i = 0; Date.now() < deadline; i++) {
    const sub = 'probe' + i;
    const sent = Date.now();
    client.ws.send(JSON.stringify(['REQ', sub, { kinds: [99999] }]));
    const answered = await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === sub), 5000);
    assert.equal(answered, true, `relay stopped answering (probe ${i})`);
    worst = Math.max(worst, Date.now() - sent);
    client.ws.send(JSON.stringify(['CLOSE', sub]));
    await wait(250);
  }
  assert.ok(worst < 2000, `relay blocked for ${worst} ms during retention`);

  const check = new Database(dbPath, { readonly: true });
  const left = check.prepare('SELECT COUNT(*) AS n FROM events').get().n;
  const orphanTags = check.prepare('SELECT COUNT(*) AS n FROM tags').get().n;
  const hasIndex = check.prepare("SELECT 1 FROM sqlite_master WHERE name = 'idx_tags_event'").get();
  check.close();
  assert.equal(left, 0, 'expected the whole backlog to be pruned');
  assert.equal(orphanTags, 0, 'expected tags to be removed with their events');
  assert.ok(hasIndex, 'expected the event_id index to be added to an existing database');
  client.ws.close();
});

test('retention keeps kind-5 deletions so a deleted event cannot come back', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `deletion-retention-${process.pid}-${Date.now()}.db`);

  const priv = randomBytes(32);
  const old = Math.floor(Date.now() / 1000) - 60 * 86400;
  const target = makeEvent({ priv, createdAt: old, content: 'deleted note' });
  const filler = makeEvent({ priv, createdAt: old, content: 'ordinary old note' });
  const deletion = makeEvent({ priv, kind: 5, createdAt: old, tags: [['e', target.id]] });

  // Seed through the relay's own storage layer, which applies the deletion, then run
  // retention's prune exactly as the relay's hourly pass does.
  const script = `
    const db = require(${JSON.stringify(path.join(__dirname, '..', 'dist', 'db.js'))});
    const target = ${JSON.stringify(target)};
    const filler = ${JSON.stringify(filler)};
    const deletion = ${JSON.stringify(deletion)};
    db.saveEvent(target);
    db.saveEvent(filler);
    db.saveEvent(deletion);
    const pruned = db.pruneOldEventsBatch(${Math.floor(Date.now() / 1000) - 30 * 86400}, 500);
    console.log(JSON.stringify({
      pruned,
      targetLeft: db.eventExists(target.id),
      fillerLeft: db.eventExists(filler.id),
      deletionLeft: db.eventExists(deletion.id),
      replay: db.saveEvent(target),
    }));
  `;
  const child = spawnSync(process.execPath, ['-e', script], {
    env: { ...process.env, DB_PATH: dbPath },
    encoding: 'utf8',
    timeout: 60000,
  });
  assert.equal(child.status, 0, child.stderr || 'prune helper failed');
  const result = JSON.parse(child.stdout.trim().split('\n').pop());

  assert.equal(result.pruned, 1, 'expected retention to prune only the ordinary old event');
  assert.equal(result.fillerLeft, false, 'the ordinary old event should be pruned');
  assert.equal(result.targetLeft, false, 'the deleted event should already be gone');
  assert.equal(result.replay, 'deleted', 'the deletion must still block replay after retention');
  assert.equal(result.deletionLeft, true, 'the kind-5 deletion must outlive the retention window');

  // With the tombstone intact, the deleted event is still refused after a
  // restart that would have pruned it away.
  const relay = await startRelay({ RETENTION_DAYS: '30' }, { dbPath });
  t.after(() => relay.kill());
  const client = await connect();
  client.ws.send(JSON.stringify(['EVENT', target]));
  assert.equal(
    await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === target.id)),
    true,
    'expected an OK response'
  );
  const ack = client.messages.find((m) => m[0] === 'OK' && m[1] === target.id);
  client.ws.close();
  assert.equal(ack[2], false, 'a deleted event must not be accepted again');
  assert.match(ack[3], /blocked: event was deleted/);
});

// ---------------------------------------------------------------------------
// Database maintenance
// ---------------------------------------------------------------------------

test('startup maintenance reclaims free pages from an old database and reports them', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `vacuum-${process.pid}-${Date.now()}.db`);

  // A database created by an older version: auto-vacuum off, with lots of
  // space left behind by deleted rows.
  const pre = new Database(dbPath);
  pre.exec('CREATE TABLE old_blobs (id INTEGER PRIMARY KEY, payload BLOB)');
  const ins = pre.prepare('INSERT INTO old_blobs (payload) VALUES (?)');
  pre.transaction(() => {
    for (let i = 0; i < 600; i++) ins.run(Buffer.alloc(8192, i % 256));
  })();
  pre.prepare('DELETE FROM old_blobs WHERE id > 100').run();
  const freeBefore = pre.pragma('freelist_count', { simple: true });
  assert.ok(freeBefore > 100, `expected free pages in the old database, got ${freeBefore}`);
  pre.close();
  const sizeBefore = fs.statSync(dbPath).size;

  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) }, { dbPath });
  t.after(() => relay.kill());

  let metrics = '';
  const deadline = Date.now() + 5000;
  while (!metrics && Date.now() < deadline) {
    try {
      metrics = await (await fetch(`http://127.0.0.1:${adminPort}/metrics`)).text();
    } catch {
      await wait(50);
    }
  }
  assert.ok(metrics, 'expected the metrics endpoint to answer');
  const metric = (name) => Number(metrics.match(new RegExp(`^${name} (\\d+)$`, 'm'))?.[1]);

  assert.equal(metric('relay_db_free_pages'), 0, 'startup should have reclaimed every free page');
  assert.ok(metric('relay_db_reclaimed_bytes_total') > 0, 'expected reclaimed bytes to be reported');
  assert.ok(metric('relay_db_size_bytes') < sizeBefore, 'database file should be smaller after reclamation');

  // The conversion must keep the remaining rows and leave the database able to
  // reclaim incrementally from then on.
  const check = new Database(dbPath, { readonly: true });
  assert.equal(check.prepare('SELECT COUNT(*) AS n FROM old_blobs').get().n, 100);
  assert.equal(check.pragma('auto_vacuum', { simple: true }), 2);
  check.close();
});

test('incremental maintenance reclaims pruned pages without a full vacuum', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `incremental-${process.pid}-${Date.now()}.db`);
  t.after(() => {
    for (const file of [dbPath, dbPath + '-wal', dbPath + '-shm']) {
      try {
        fs.rmSync(file, { force: true });
      } catch {
        // best-effort cleanup
      }
    }
  });

  // Another test already loads dist/db.js into this process with the default
  // DB_PATH, so run this in a child where the path can be ours.
  const script = `
    const fs = require('fs');
    const { createHash } = require('crypto');
    const db = require(${JSON.stringify(path.join(__dirname, '..', 'dist', 'db.js'))});
    const old = Math.floor(Date.now() / 1000) - 60 * 86400;
    for (let i = 0; i < 400; i++) {
      db.saveEvent({
        id: createHash('sha256').update('maint' + i).digest('hex'),
        pubkey: 'a'.repeat(64),
        created_at: old,
        kind: 1,
        tags: [],
        content: 'x'.repeat(16 * 1024),
        sig: 'c'.repeat(128),
      });
    }
    db.checkpointWal();
    const sizeAfterInsert = fs.statSync(${JSON.stringify(dbPath)}).size;

    // Drop the whole backlog the way retention does.
    let deleted = 0;
    for (;;) {
      const n = db.pruneOldEventsBatch(Math.floor(Date.now() / 1000) - 30 * 86400, 100);
      deleted += n;
      if (n < 100) break;
    }
    const freed = db.getDbSpaceStats();

    // Reclaim in batches, as the relay's maintenance pass does.
    let remaining = freed.freePages;
    let reclaimedPages = 0;
    for (let i = 0; i < 100 && remaining > 0; i++) {
      const result = db.reclaimFreePages(100);
      reclaimedPages += result.reclaimedPages;
      remaining = result.remainingPages;
    }
    db.checkpointWal();
    console.log(JSON.stringify({
      deleted,
      freeBefore: freed.freePages,
      remaining,
      reclaimedPages,
      reclaimedBytes: db.getReclaimedBytes(),
      sizeAfterInsert,
      sizeAfter: fs.statSync(${JSON.stringify(dbPath)}).size,
    }));
  `;
  const child = spawnSync(process.execPath, ['-e', script], {
    env: { ...process.env, DB_PATH: dbPath },
    encoding: 'utf8',
    timeout: 60000,
  });
  assert.equal(child.status, 0, child.stderr || 'maintenance child failed');
  const result = JSON.parse(child.stdout.trim());

  assert.equal(result.deleted, 400, 'expected the whole backlog to be pruned');
  assert.ok(result.freeBefore > 100, `expected free pages after pruning, got ${result.freeBefore}`);
  assert.equal(result.remaining, 0, 'expected every free page to be reclaimed');
  assert.ok(result.reclaimedPages > 100, `expected batches to reclaim pages, got ${result.reclaimedPages}`);
  assert.ok(result.reclaimedBytes > 0, 'expected reclaimed bytes to be reported');
  assert.ok(result.sizeAfter < result.sizeAfterInsert, 'the file should shrink after pruning and reclamation');
});

// ---------------------------------------------------------------------------
// Multi-process stats
// ---------------------------------------------------------------------------

test('admin stats cover connections and buffers from every relay process', { timeout: 90000 }, async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `shared-stats-${process.pid}-${Date.now()}.db`);
  const adminA = nextAdminPort();
  const adminB = nextAdminPort();
  // Both relays share one 127.0.0.1 connection-rate bucket in this database, so
  // the readiness probes plus the test's clients could drain it and be refused -
  // which reads exactly like "relay A cannot see relay B's connection". Raise the
  // bucket out of the way; this test is about stats, not about rate limiting.
  const shared = {
    RATE_LIMIT_MESSAGES: '100000',
    RATE_LIMIT_BURST: '100000',
    IP_CONNECT_RATE: '1000',
    IP_CONNECT_BURST: '1000',
  };
  await assertPortFree(7904);
  await assertPortFree(7905);
  const relayA = await startRelay({ ...shared, ADMIN_PORT: String(adminA) }, { port: 7904, dbPath });
  const relayB = await startRelay({ ...shared, ADMIN_PORT: String(adminB) }, { port: 7905, dbPath });
  t.after(async () => {
    await relayA.kill();
    await relayB.kill();
  });

  async function metric(adminPort, name) {
    const text = await (await fetch(`http://127.0.0.1:${adminPort}/metrics`)).text();
    const match = new RegExp(`^${name} (\\d+)$`, 'm').exec(text);
    assert.ok(match, `expected ${name} on relay ${adminPort}'s /metrics`);
    return parseInt(match[1], 10);
  }
  async function waitForMetric(adminPort, name, predicate, timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs;
    let value = 0;
    while (Date.now() < deadline) {
      value = await metric(adminPort, name);
      if (predicate(value)) return value;
      await wait(100);
    }
    return value;
  }

  // A connection to relay B must count in relay A's panel, and the peak is
  // shared rather than each process reporting only its own.
  // A socket only counts once the relay has welcomed it. Accepting the TCP
  // connection says nothing on its own: the relay can still refuse it
  // afterwards (global cap, per-IP cap, connection rate) and close it before it
  // is ever counted as a connection.
  const clientA = await connectUntilWelcome(7904);
  const clientB = await connectUntilWelcome(7905);
  assert.equal(
    await waitForMetric(adminA, 'relay_connections', (v) => v === 2), 2,
    "relay A should count relay B's connection" + stderrOf('relay A', relayA) + stderrOf('relay B', relayB)
  );
  assert.equal(
    await waitForMetric(adminB, 'relay_connections', (v) => v === 2), 2,
    "relay B should count relay A's connection" + stderrOf('relay A', relayA) + stderrOf('relay B', relayB)
  );
  assert.equal(
    await waitForMetric(adminA, 'relay_connections_seen_max', (v) => v >= 2), 2,
    'the connection peak should be shared between processes' +
      stderrOf('relay A', relayA) +
      stderrOf('relay B', relayB)
  );

  // Closing it must drop the fleet count as seen from the other process.
  clientB.ws.close();
  assert.equal(
    await waitForMetric(adminA, 'relay_connections', (v) => v === 1), 1,
    "relay A should see relay B's connection close" + stderrOf('relay A', relayA) + stderrOf('relay B', relayB)
  );

  // Queue a large result set on relay B behind a client that stops reading.
  const body = 'x'.repeat(64 * 1024);
  const events = Array.from({ length: 160 }, (_, i) =>
    makeEvent({ kind: 1040, content: `${i}:${body}` })
  );
  for (const e of events) clientA.ws.send(JSON.stringify(['EVENT', e]));
  const stored = await waitFor(
    () => events.every((e) => clientA.messages.some((m) => m[0] === 'OK' && m[1] === e.id && m[2] === true)),
    30000
  );
  assert.equal(stored, true, 'expected every event to be stored');

  const slow = await connectUntilWelcome(7905);
  assert.ok(slow.ws._socket, 'expected the underlying TCP socket');
  slow.ws._socket.pause();
  slow.ws.send(JSON.stringify(['REQ', 'cross', { kinds: [1040], limit: 1000 }]));

  // The stored result set waits for the client's pong as retained pages. Live
  // events do not wait, so publishing to relay B fills its send buffer.
  const livePublisher = await connectUntilWelcome(7905);
  for (let i = 0; i < 160; i++) {
    livePublisher.ws.send(JSON.stringify(['EVENT', makeEvent({ kind: 1040, content: `live ${i}:${body}` })]));
  }

  // Relay A has no paused client and no queued events, so a non-zero value for
  // either gauge can only come from relay B's published stats.
  const remoteBuffered = await waitForMetric(adminA, 'relay_ws_send_buffer_bytes', (v) => v > 0);
  assert.ok(
    remoteBuffered > 0,
    "relay A should report relay B's queued send bytes" + stderrOf('relay A', relayA) + stderrOf('relay B', relayB)
  );
  const remoteRetained = await waitForMetric(adminA, 'relay_req_retained_bytes', (v) => v > 0);
  assert.ok(
    remoteRetained > 0,
    "relay A should report relay B's retained REQ pages" + stderrOf('relay A', relayA) + stderrOf('relay B', relayB)
  );

  clientA.ws.close();
  livePublisher.ws.close();
  // The peer is paused, so a close handshake would never complete and ws would
  // keep the test process alive for its 30 s close timeout.
  slow.ws.terminate();
});

