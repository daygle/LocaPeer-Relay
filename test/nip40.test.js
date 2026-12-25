'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const Database = require('better-sqlite3');

const { TMP_DIR, makeEvent, startRelay, connect, wait, waitFor } = require('./helpers');

// ---------------------------------------------------------------------------
// NIP-40 expiration
// ---------------------------------------------------------------------------

test('NIP-40: rejects an already-expired event and stops serving one that expires', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const now = Math.floor(Date.now() / 1000);

  const expired = makeEvent({ tags: [['expiration', String(now - 60)]] });
  client.ws.send(JSON.stringify(['EVENT', expired]));
  const rejected = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === expired.id));
  const rejectedMsg = client.messages.find((m) => m[0] === 'OK' && m[1] === expired.id);
  assert.equal(rejected, true, 'expected an OK response');
  assert.equal(rejectedMsg[2], false);
  assert.match(rejectedMsg[3], /expired/);

  // A future expiration is stored and served until the timestamp passes.
  const expiring = makeEvent({ tags: [['expiration', String(now + 3)]] });
  client.ws.send(JSON.stringify(['EVENT', expiring]));
  const stored = await waitFor(
    () => client.messages.some((m) => m[0] === 'OK' && m[1] === expiring.id && m[2] === true)
  );
  assert.equal(stored, true, 'an event with a future expiration must be stored');

  client.ws.send(JSON.stringify(['REQ', 'before', { ids: [expiring.id] }]));
  assert.equal(
    await waitFor(() => client.messages.some((m) => m[0] === 'EVENT' && m[1] === 'before')),
    true,
    'expected the event to be served before it expired'
  );
  client.ws.send(JSON.stringify(['CLOSE', 'before']));

  await wait(4000);

  client.ws.send(JSON.stringify(['REQ', 'after', { ids: [expiring.id] }]));
  assert.equal(
    await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'after')),
    true,
    'expected EOSE'
  );
  assert.equal(
    client.messages.some((m) => m[0] === 'EVENT' && m[1] === 'after'),
    false,
    'an expired event must not be served, even before maintenance deletes it'
  );
  client.ws.close();
});

test('NIP-40: maintenance removes expired events, including ones stored before the upgrade', { timeout: 40000 }, async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `expire-prune-${process.pid}-${Date.now()}.db`);
  t.after(() => {
    for (const file of [dbPath, dbPath + '-wal', dbPath + '-shm']) {
      try {
        fs.rmSync(file, { force: true });
      } catch {
        // best-effort cleanup
      }
    }
  });

  // Store an event that expires shortly, then let the timestamp pass.
  const first = await startRelay({}, { dbPath, keepDbFiles: true });
  const client = await connect();
  const expiring = makeEvent({
    tags: [['expiration', String(Math.floor(Date.now() / 1000) + 2)]],
  });
  client.ws.send(JSON.stringify(['EVENT', expiring]));
  const stored = await waitFor(
    () => client.messages.some((m) => m[0] === 'OK' && m[1] === expiring.id && m[2] === true)
  );
  assert.equal(stored, true, 'expected the expiring event to be stored');
  client.ws.close();
  await first.kill();

  // An event written before NIP-40 support has the tag but no expiration row
  // until the startup backfill records it.
  const legacyId = createHash('sha256').update('legacy-expiration').digest('hex');
  const legacyExpiration = Math.floor(Date.now() / 1000) - 60;
  const seed = new Database(dbPath);
  seed.prepare(
    'INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(
    legacyId,
    'a'.repeat(64),
    legacyExpiration,
    1,
    JSON.stringify([['expiration', String(legacyExpiration)]]),
    'legacy',
    'c'.repeat(128)
  );
  // A database upgraded from before NIP-40 has not run the one-time scan yet.
  seed.prepare("DELETE FROM relay_meta WHERE key = 'expiration_backfill_done'").run();
  seed.close();

  await wait(3000);

  const restarted = await startRelay({}, { dbPath, keepDbFiles: true });
  t.after(() => restarted.kill());

  const check = new Database(dbPath, { readonly: true });
  let remaining = -1;
  const pruned = await waitFor(() => {
    remaining = check.prepare('SELECT COUNT(*) AS n FROM events WHERE id IN (?, ?)').get(
      expiring.id,
      legacyId
    ).n;
    return remaining === 0;
  }, 15000);
  const expirationRows = check
    .prepare('SELECT COUNT(*) AS n FROM event_expirations WHERE event_id IN (?, ?)')
    .get(expiring.id, legacyId).n;
  check.close();

  assert.equal(pruned, true, `expected maintenance to prune both expired events, ${remaining} left`);
  assert.equal(expirationRows, 0, 'expiration rows should be removed with their events');
});

test('NIP-40: the expiration backfill records completion so restarts skip the scan', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `expire-marker-${process.pid}-${Date.now()}.db`);
  t.after(() => {
    for (const file of [dbPath, dbPath + '-wal', dbPath + '-shm']) {
      try {
        fs.rmSync(file, { force: true });
      } catch {
        // best-effort cleanup
      }
    }
  });

  // A fresh database has nothing to scan, but completing the scan is recorded.
  const first = await startRelay({}, { dbPath, keepDbFiles: true });
  const probe = new Database(dbPath, { readonly: true });
  let marker;
  const recorded = await waitFor(() => {
    marker = probe.prepare("SELECT value FROM relay_meta WHERE key = 'expiration_backfill_done'").get();
    return marker?.value === '1';
  }, 5000);
  probe.close();
  await first.kill();
  assert.equal(recorded, true, 'the completed backfill should be recorded in the database');

  // Only that one-time scan could discover this row. A restart must not scan,
  // so the event stays untouched.
  const legacyId = createHash('sha256').update('marker-legacy').digest('hex');
  const past = Math.floor(Date.now() / 1000) - 60;
  const seed = new Database(dbPath);
  seed.prepare(
    'INSERT INTO events (id, pubkey, created_at, kind, tags, content, sig) VALUES (?, ?, ?, ?, ?, ?, ?)'
  ).run(
    legacyId,
    'a'.repeat(64),
    past,
    1,
    JSON.stringify([['expiration', String(past)]]),
    'legacy',
    'c'.repeat(128)
  );
  seed.close();

  const restarted = await startRelay({}, { dbPath, keepDbFiles: true });
  t.after(() => restarted.kill());
  await wait(1500);

  const check = new Database(dbPath, { readonly: true });
  const expirationRows = check
    .prepare('SELECT COUNT(*) AS n FROM event_expirations WHERE event_id = ?')
    .get(legacyId).n;
  const eventRows = check.prepare('SELECT COUNT(*) AS n FROM events WHERE id = ?').get(legacyId).n;
  check.close();

  assert.equal(expirationRows, 0, 'a restart must not rescan stored events');
  assert.equal(eventRows, 1, 'the seeded event should be left alone once the scan is recorded');
});

test('NIP-40: malformed expiration tags are ignored rather than read as numbers', () => {
  const { expirationOf } = require('../dist/verify.js');
  for (const bad of ['', ' ', '0x10', '+5', '1e3', '1.5', '-1', '999999999999999999999']) {
    assert.equal(expirationOf([['expiration', bad]]), null, `expected ${JSON.stringify(bad)} to be ignored`);
  }
  assert.equal(expirationOf([['expiration', '1700000000']]), 1700000000);
  assert.equal(expirationOf([['expiration'], ['expiration', '42']]), 42);
  assert.equal(expirationOf([['expiration', ''], ['expiration', '42']]), null);
});

