'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { createHash, randomBytes } = require('node:crypto');
const WebSocket = require('ws');
const Database = require('better-sqlite3');
const { schnorr } = require('@noble/curves/secp256k1.js');
const { hexToBytes } = require('@noble/curves/utils.js');

const PORT = parseInt(process.env.TEST_PORT ?? '7899', 10);
const DIST_INDEX = path.join(__dirname, '..', 'dist', 'index.js');
const TMP_DIR = path.join(__dirname, '.tmp');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeEvent({ content = 'hello world', tags = [], kind = 1, priv, createdAt } = {}) {
  const key = priv || randomBytes(32);
  const pubkey = Buffer.from(schnorr.getPublicKey(key)).toString('hex');
  const created_at = createdAt ?? Math.floor(Date.now() / 1000);
  const id = createHash('sha256')
    .update(JSON.stringify([0, pubkey, created_at, kind, tags, content]))
    .digest('hex');
  let sigRaw = schnorr.sign(hexToBytes(id), key);
  if (typeof sigRaw.toCompactRawBytes === 'function') sigRaw = sigRaw.toCompactRawBytes();
  const sig = Buffer.from(sigRaw).toString('hex');
  return { id, pubkey, created_at, kind, tags, content, sig };
}

async function killRelay(relay) {
  if (relay.child.exitCode === null) {
    relay.child.kill();
    const exited = await new Promise((resolve) => {
      relay.child.once('exit', () => resolve(true));
      setTimeout(() => resolve(false), 2000); // safety timeout
    });
    if (!exited && relay.child.exitCode === null) {
      // A stream paused behind a non-reading client holds a drain timer that
      // can delay the graceful exit past the timeout. Left alone, the process
      // keeps the port and database open and poisons the next test.
      relay.child.kill('SIGKILL');
      await new Promise((resolve) => {
        relay.child.once('exit', resolve);
        setTimeout(resolve, 2000);
      });
    }
  }
  if (relay.keepDbFiles) return; // caller wants the database to survive
  for (const file of [
    relay.dbPath,
    relay.dbPath + '-wal',
    relay.dbPath + '-shm',
    path.join(path.dirname(relay.dbPath), 'tunnel.env'),
  ]) {
    try {
      fs.rmSync(file, { force: true });
    } catch {
      // best-effort cleanup
    }
  }
}

async function startRelay(extraEnv = {}, opts = {}) {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = opts.dbPath ?? path.join(TMP_DIR, `test-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.db`);
  const child = spawn(process.execPath, [DIST_INDEX], {
    env: { ...process.env, PORT: String(opts.port ?? PORT), DB_PATH: dbPath, ...extraEnv },
    stdio: 'ignore',
  });
  const relay = { child, dbPath, keepDbFiles: !!opts.keepDbFiles, alive: () => child.exitCode === null };
  relay.kill = () => killRelay(relay);

  // Wait until the server accepts connections.
  await new Promise((resolve, reject) => {
    const poll = setInterval(() => {
      const probe = new WebSocket(`ws://127.0.0.1:${opts.port ?? PORT}`);
      probe.on('open', () => {
        clearInterval(poll);
        // Wait for the server to process our close so readiness implies the
        // probe no longer holds a connection slot, lease, or rate token.
        probe.on('close', resolve);
        probe.close();
      });
      probe.on('error', () => {});
    }, 100);
    child.once('exit', (code) => {
      clearInterval(poll);
      reject(new Error(`relay exited early with code ${code}`));
    });
    setTimeout(() => {
      clearInterval(poll);
      reject(new Error('relay did not start within 5s'));
    }, 5000);
  });

  return relay;
}

function connect(port = PORT, headers = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`, { headers });
    const messages = [];
    ws.on('message', (buf) => messages.push(JSON.parse(buf.toString())));
    ws.on('open', () => resolve({ ws, messages }));
    ws.on('error', reject);
  });
}

// Keep trying to connect until the relay accepts us (welcome NOTICE), for
// cases where a slot must first free up asynchronously.
async function connectUntilWelcome(port, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const c = await connect(port);
    const welcome = await waitFor(() => c.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('welcome')), 300);
    if (welcome) return c;
    c.ws.close();
    await wait(100);
  }
  throw new Error(`relay on port ${port} never accepted a connection`);
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(predicate, timeoutMs = 3000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (predicate()) return true;
    await wait(25);
  }
  return predicate();
}

function noticesOf(messages) {
  return messages.filter((m) => m[0] === 'NOTICE').map((m) => m[1]);
}

// ---------------------------------------------------------------------------
// Malformed REQ filters must be rejected, never crash the relay
// ---------------------------------------------------------------------------

const malformedFilters = [
  ['null filter', ['REQ', 's1', null]],
  ['string filter', ['REQ', 's2', 'notafilter']],
  ['number filter', ['REQ', 's3', 42]],
  ['array filter', ['REQ', 's4', [1, 2]]],
  ['non-array ids', ['REQ', 's5', { ids: 'notanarray' }]],
  ['non-array #e', ['REQ', 's6', { '#e': 'xyz' }]],
  ['non-integer since', ['REQ', 's7', { since: 'yesterday' }]],
  ['non-positive limit', ['REQ', 's8', { limit: -1 }]],
  ['ids over cap', ['REQ', 's9', { ids: Array.from({ length: 200 }, () => 'a'.repeat(64)) }]],
  ['kinds over cap', ['REQ', 's10', { kinds: Array.from({ length: 200 }, (_, i) => i) }]],
];

for (const [label, payload] of malformedFilters) {
  test(`rejects ${label} without crashing`, async (t) => {
    const relay = await startRelay();
    t.after(() => relay.kill());

    const client = await connect();
    client.ws.send(JSON.stringify(payload));
    const gotNotice = await waitFor(() => noticesOf(client.messages).some((n) => n.includes('malformed filter')));
    client.ws.close();

    assert.equal(relay.alive(), true, 'server must survive a malformed REQ');
    assert.equal(gotNotice, true, `expected NOTICE rejecting ${label}`);
  });
}

test('survives a filter far over the ws maxPayload (connection dropped, no crash)', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  client.ws.send(JSON.stringify(['REQ', 'big', { ids: Array.from({ length: 40000 }, () => 'a'.repeat(64)) }]));
  // Payload exceeds maxPayload (1MB), so the connection should get dropped;
  // the important assertion is that the server process survives.
  await wait(500);
  assert.equal(relay.alive(), true, 'server must survive an oversized message');
  client.ws.close();
});

test('accepts a REQ with exactly the max array size (100 ids)', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  client.ws.send(JSON.stringify(['REQ', 'ok', { ids: Array.from({ length: 100 }, () => 'a'.repeat(64)) }]));
  const gotEose = await waitFor(() => client.messages.some((m) => m[0] === 'EOSE'));
  assert.equal(gotEose, true, 'expected EOSE for a valid REQ');
  client.ws.close();
});

// ---------------------------------------------------------------------------
// Malformed / invalid EVENTs
// ---------------------------------------------------------------------------

test('rejects a structurally invalid EVENT with NOTICE', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  client.ws.send(JSON.stringify(['EVENT', { id: 'x', pubkey: 'y' }]));
  const gotNotice = await waitFor(() => noticesOf(client.messages).some((n) => n.includes('invalid')));
  assert.equal(gotNotice, true, 'expected NOTICE for structurally invalid event');
  client.ws.close();
});

test('rejects an oversized event (OK false: event too large)', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const event = makeEvent({ content: 'x'.repeat(600000) });
  client.ws.send(JSON.stringify(['EVENT', event]));
  const ok = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id));
  const msg = client.messages.find((m) => m[0] === 'OK' && m[1] === event.id);
  assert.equal(ok, true, 'expected an OK response');
  assert.equal(msg[2], false);
  assert.match(msg[3], /too large/);
  client.ws.close();
});

test('rejects an event whose id does not match its contents', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const event = makeEvent();
  event.content = 'tampered after id was computed';
  client.ws.send(JSON.stringify(['EVENT', event]));
  const ok = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id));
  const msg = client.messages.find((m) => m[0] === 'OK' && m[1] === event.id);
  assert.equal(ok, true, 'expected an OK response');
  assert.equal(msg[2], false);
  assert.match(msg[3], /id does not match/);
  client.ws.close();
});

test('rejects an event dated too far in the future', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const now = Math.floor(Date.now() / 1000);

  // An hour ahead would sort above every real event in an ordered query and
  // would never fall inside the past-only retention cutoff.
  const future = makeEvent({ createdAt: now + 60 * 60 });
  client.ws.send(JSON.stringify(['EVENT', future]));
  const rejected = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === future.id));
  const msg = client.messages.find((m) => m[0] === 'OK' && m[1] === future.id);
  assert.equal(rejected, true, 'expected an OK response');
  assert.equal(msg[2], false);
  assert.match(msg[3], /created_at.*future/);

  // Ordinary client clock skew inside the allowance is still accepted.
  const skewed = makeEvent({ createdAt: now + 60 });
  client.ws.send(JSON.stringify(['EVENT', skewed]));
  const accepted = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === skewed.id));
  const okMsg = client.messages.find((m) => m[0] === 'OK' && m[1] === skewed.id);
  assert.equal(accepted, true, 'expected an OK response');
  assert.equal(okMsg[2], true, 'an event within the skew allowance must be stored');

  // The rejected event was never stored, so a REQ cannot return it.
  client.ws.send(JSON.stringify(['REQ', 'future-check', { ids: [future.id] }]));
  const eose = await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'future-check'));
  assert.equal(eose, true, 'expected EOSE');
  const returned = client.messages.some((m) => m[0] === 'EVENT' && m[1] === 'future-check');
  assert.equal(returned, false, 'the future-dated event must not be stored');
  client.ws.close();
});

test('rejects an event with a bad signature', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  // Build the event with pubkey A but sign with a different key B.
  const keyA = randomBytes(32);
  const event = makeEvent({ priv: keyA });
  const otherKey = randomBytes(32);
  let badSig = schnorr.sign(hexToBytes(event.id), otherKey);
  if (typeof badSig.toCompactRawBytes === 'function') badSig = badSig.toCompactRawBytes();
  event.sig = Buffer.from(badSig).toString('hex');
  client.ws.send(JSON.stringify(['EVENT', event]));
  const ok = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id));
  const msg = client.messages.find((m) => m[0] === 'OK' && m[1] === event.id);
  assert.equal(ok, true, 'expected an OK response');
  assert.equal(msg[2], false);
  assert.match(msg[3], /signature/);
  client.ws.close();
});

// ---------------------------------------------------------------------------
// Happy path: store, duplicate, and query events back
// ---------------------------------------------------------------------------

test('stores a valid signed event, reports duplicates, and returns it via REQ', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const event = makeEvent();

  // Publish twice: first accepted, second reported as duplicate.
  client.ws.send(JSON.stringify(['EVENT', event]));
  await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id && m[2] === true));
  client.ws.send(JSON.stringify(['EVENT', event]));
  const dup = await waitFor(() =>
    client.messages.some((m) => m[0] === 'OK' && m[1] === event.id && typeof m[3] === 'string' && m[3].startsWith('duplicate'))
  );
  assert.equal(dup, true, 'expected duplicate OK');

  // Query it back by author + kind.
  client.ws.send(JSON.stringify(['REQ', 'back', { kinds: [1], authors: [event.pubkey] }]));
  const gotEvent = await waitFor(() => client.messages.some((m) => m[0] === 'EVENT' && m[1] === 'back' && m[2].id === event.id));
  const gotEose = await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'back'));
  assert.equal(gotEvent, true, 'expected stored event in REQ response');
  assert.equal(gotEose, true, 'expected EOSE');

  // A filter that matches nothing still gets EOSE, no events.
  client.ws.send(JSON.stringify(['REQ', 'none', { kinds: [99999] }]));
  const noneEose = await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'none'));
  const stray = client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'none');
  assert.equal(noneEose, true, 'expected EOSE for empty result');
  assert.equal(stray.length, 0, 'expected no events for a non-matching filter');

  client.ws.close();
});

test('matches NIP-01 #p tag filters', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const peer = randomBytes(32);
  const event = makeEvent({ tags: [['p', Buffer.from(peer).toString('hex')]] });
  client.ws.send(JSON.stringify(['EVENT', event]));
  await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id));

  client.ws.send(JSON.stringify(['REQ', 'tag', { '#p': [Buffer.from(peer).toString('hex')] }]));
  const gotEvent = await waitFor(() => client.messages.some((m) => m[0] === 'EVENT' && m[1] === 'tag' && m[2].id === event.id));
  assert.equal(gotEvent, true, 'expected event matching #p filter');
  client.ws.close();
});

test('matches NIP-01 id prefix filters', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const event = makeEvent();
  client.ws.send(JSON.stringify(['EVENT', event]));
  await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id && m[2] === true));

  // Query by an 8-char id prefix; must still match the stored event.
  client.ws.send(JSON.stringify(['REQ', 'prefix', { ids: [event.id.slice(0, 8)] }]));
  const gotEvent = await waitFor(() =>
    client.messages.some((m) => m[0] === 'EVENT' && m[1] === 'prefix' && m[2].id === event.id)
  );
  assert.equal(gotEvent, true, 'expected event matching id prefix');
  client.ws.close();
});

// ---------------------------------------------------------------------------
// LocaPeer client compatibility
// ---------------------------------------------------------------------------

test('accepts a LocaPeer inline-image sized event (~320 KB) by default', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  // A 150 KB JPEG, Base64'd, NIP-44 padded and Base64'd again is ~306 KB.
  const event = makeEvent({ kind: 44, content: 'A'.repeat(320000), tags: [['p', 'b'.repeat(64)]] });
  client.ws.send(JSON.stringify(['EVENT', event]));
  const ok = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id));
  const msg = client.messages.find((m) => m[0] === 'OK' && m[1] === event.id);
  assert.equal(ok, true, 'expected an OK response');
  assert.equal(msg[2], true, `expected acceptance, got: ${msg[3]}`);
  client.ws.close();
});

test('answers a rate-limited EVENT with OK false "rate-limited:"', async (t) => {
  const relay = await startRelay({ RATE_LIMIT_MESSAGES: '1', RATE_LIMIT_BURST: '2' });
  t.after(() => relay.kill());

  const client = await connect();
  const events = Array.from({ length: 4 }, (_, i) => makeEvent({ content: `burst ${i}` }));
  for (const e of events) client.ws.send(JSON.stringify(['EVENT', e]));
  const got = await waitFor(() => events.every((e) => client.messages.some((m) => m[0] === 'OK' && m[1] === e.id)));
  assert.equal(got, true, 'expected an OK for every EVENT, throttled or not');
  const limited = client.messages.filter((m) => m[0] === 'OK' && m[2] === false && /^rate-limited:/.test(m[3]));
  assert.ok(limited.length >= 1, 'expected at least one rate-limited OK');
  client.ws.close();
});

test('answers a malformed EVENT with a readable id with OK false "invalid:"', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const id = 'c'.repeat(64);
  client.ws.send(JSON.stringify(['EVENT', { id, pubkey: 'y' }]));
  const got = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === id && m[2] === false && /^invalid:/.test(m[3])));
  assert.equal(got, true, 'expected OK false invalid');
  client.ws.close();
});

test('NIP-09: a kind-5 event deletes the author\'s referenced events only', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const author = randomBytes(32);
  const other = randomBytes(32);
  const target = makeEvent({ kind: 44, content: 'secret', priv: author });
  const foreign = makeEvent({ kind: 44, content: 'not yours', priv: other });
  for (const e of [target, foreign]) {
    client.ws.send(JSON.stringify(['EVENT', e]));
    await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === e.id && m[2] === true));
  }

  const peer = 'd'.repeat(64);
  const deletion = makeEvent({
    kind: 5,
    content: 'Deleting message',
    tags: [['e', target.id], ['e', foreign.id], ['p', peer]],
    priv: author,
  });
  client.ws.send(JSON.stringify(['EVENT', deletion]));
  await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === deletion.id && m[2] === true));

  client.ws.send(JSON.stringify(['REQ', 'del', { ids: [target.id, foreign.id, deletion.id] }]));
  await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'del'));
  const ids = client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'del').map((m) => m[2].id);
  assert.ok(!ids.includes(target.id), 'author\'s event must be deleted');
  assert.ok(ids.includes(foreign.id), 'another author\'s event must survive');
  assert.ok(ids.includes(deletion.id), 'the deletion event itself is kept for offline peers');

  // Re-publishing the deleted event is refused.
  client.ws.send(JSON.stringify(['EVENT', target]));
  const blocked = await waitFor(() =>
    client.messages.some((m) => m[0] === 'OK' && m[1] === target.id && m[2] === false && /^blocked:/.test(m[3]))
  );
  assert.equal(blocked, true, 'expected re-published deleted event to be blocked');
  client.ws.close();
});

test('honours a REQ limit of 1000 (LocaPeer heartbeat catch-up)', async (t) => {
  const relay = await startRelay({ RATE_LIMIT_MESSAGES: '100000', RATE_LIMIT_BURST: '100000' });
  t.after(() => relay.kill());

  const client = await connect();
  const key = randomBytes(32);
  const events = Array.from({ length: 600 }, (_, i) => makeEvent({ kind: 1040, content: `hb ${i}`, priv: key }));
  for (const e of events) client.ws.send(JSON.stringify(['EVENT', e]));
  await waitFor(() => client.messages.filter((m) => m[0] === 'OK').length >= events.length, 15000);

  client.ws.send(JSON.stringify(['REQ', 'hb', { kinds: [1040], authors: [events[0].pubkey], limit: 1000 }]));
  await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'hb'), 10000);
  const got = client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'hb').length;
  assert.equal(got, 600, 'expected all 600 events, not a 500 cap');
  client.ws.close();
});

test('NIP-11 advertises NIP-09 and the event size limit', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const res = await fetch(`http://127.0.0.1:${PORT}/`, { headers: { Accept: 'application/nostr+json' } });
  const info = await res.json();
  assert.ok(info.supported_nips.includes(9));
  assert.equal(info.limitation.max_content_length, 524288);
  assert.equal(info.limitation.max_limit, 1000);
});

// ---------------------------------------------------------------------------
// Connection limits and rate limiting
// ---------------------------------------------------------------------------

test('rejects connections over the max-connections cap', async (t) => {
  const relay = await startRelay({ MAX_CONNECTIONS: '1' });
  t.after(() => relay.kill());

  const first = await connect();
  const second = await connect();

  const gotNotice = waitFor(() => second.messages.some((m) => m[0] === 'NOTICE'));
  const closed = new Promise((resolve) => {
    second.ws.on('close', () => resolve(true));
    setTimeout(() => resolve(false), 2000);
  });

  assert.equal(await gotNotice, true, 'expected NOTICE on rejected connection');
  assert.equal(await closed, true, 'expected rejected connection to be closed');
  assert.equal(relay.alive(), true, 'server must survive rejected connections');
  first.ws.close();
});

test('a large outbox flush is throttled, not disconnected and flood-banned', async (t) => {
  // LocaPeer re-sends its whole outbox when a socket opens. A 150-event flush
  // against a burst of 100 must throttle the excess with "rate-limited:" OKs
  // (the app retries those) and keep the connection open. Closing it would
  // count as flooding - 5 strikes - and AUTOBAN_STRIKES=3 means that single
  // close would ban the address outright.
  const relay = await startRelay({
    RATE_LIMIT_MESSAGES: '1',
    RATE_LIMIT_BURST: '100',
    AUTOBAN_STRIKES: '3',
  });
  t.after(() => relay.kill());

  const realIp = { 'CF-Connecting-IP': '203.0.113.77' };
  const client = await connect(PORT, realIp);
  const events = Array.from({ length: 150 }, (_, i) => makeEvent({ content: `outbox ${i}` }));
  for (const e of events) client.ws.send(JSON.stringify(['EVENT', e]));

  const answered = await waitFor(
    () => events.every((e) => client.messages.some((m) => m[0] === 'OK' && m[1] === e.id)),
    15000
  );
  assert.equal(answered, true, 'expected every flushed EVENT to be answered');

  const accepted = client.messages.filter((m) => m[0] === 'OK' && m[2] === true).length;
  const limited = client.messages.filter((m) => m[0] === 'OK' && m[2] === false && /^rate-limited:/.test(m[3])).length;
  assert.ok(accepted >= 100, `expected the whole burst to be accepted, got ${accepted}`);
  assert.ok(limited >= 1, 'expected the excess to be answered with a retryable rate-limited OK');
  assert.equal(accepted + limited, events.length, 'expected every EVENT to be accepted or rate-limited');

  // Give any (incorrect) close a moment to land before checking.
  await wait(200);
  assert.equal(client.ws.readyState, WebSocket.OPEN, 'a throttled backlog flush must not close the connection');
  assert.equal(
    noticesOf(client.messages).some((n) => n.includes('closing connection')),
    false,
    'expected no flood-close NOTICE'
  );

  // No flood strike was recorded: the same address can still connect. A flood
  // close would have applied 5 strikes and banned it (threshold is 3).
  assert.equal(await upgradeOutcome(realIp), 'open', 'expected the flushing IP not to be banned');
  assert.equal(relay.alive(), true, 'server must survive a throttled backlog flush');
  client.ws.close();
});

test('rate limits messages per connection and closes after repeated violations', async (t) => {
  const relay = await startRelay({ RATE_LIMIT_MESSAGES: '60', RATE_LIMIT_BURST: '5' });
  t.after(() => relay.kill());

  const client = await connect();
  // Attach the close listener up front so it can't miss an early close.
  const closed = new Promise((resolve) => {
    client.ws.on('close', () => resolve(true));
    setTimeout(() => resolve(false), 2000);
  });

  // Burst of 5 plus 10 violations before close means ~15 messages kill the
  // connection; 20 ensures the limit is hit.
  for (let i = 0; i < 20; i++) {
    client.ws.send(JSON.stringify(['BOGUS', 'x']));
  }

  const gotNotice = await waitFor(() => noticesOf(client.messages).some((n) => n.includes('rate limit')));
  assert.equal(gotNotice, true, 'expected rate-limit NOTICE');
  assert.equal(await closed, true, 'expected rate-limited connection to be closed');
  assert.equal(relay.alive(), true, 'server must survive rate-limited clients');
});

test('a sustained flood past the burst-scaled ceiling disconnects and flood-strikes the IP', async (t) => {
  // Burst 50 means the close ceiling is max(10, 50) = 50 consecutive throttled
  // messages. A client that stops there is throttled, not punished; one that
  // keeps going must still be disconnected and take the 5-strike flood penalty
  // (AUTOBAN_STRIKES=5, so that single penalty bans the address).
  const adminPort = nextAdminPort();
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    RATE_LIMIT_MESSAGES: '1',
    RATE_LIMIT_BURST: '50',
    AUTOBAN_STRIKES: '5',
  });
  t.after(() => relay.kill());

  const realIp = { 'CF-Connecting-IP': '203.0.113.88' };
  const client = await connect(PORT, realIp);
  const closed = new Promise((resolve) => {
    client.ws.on('close', () => resolve(true));
    setTimeout(() => resolve(false), 5000);
  });
  const limitedCount = () =>
    client.messages.filter((m) => m[0] === 'OK' && m[2] === false && /^rate-limited:/.test(m[3])).length;
  const closingNotice = () => noticesOf(client.messages).some((n) => n.includes('closing connection'));

  // Use the whole burst, then add the 10 violations that used to be the fixed
  // ceiling: the burst-scaled ceiling must keep the connection open here.
  const burst = Array.from({ length: 50 }, (_, i) => makeEvent({ content: `flood a${i}` }));
  for (const e of burst) client.ws.send(JSON.stringify(['EVENT', e]));
  const burstAccepted = await waitFor(
    () => burst.every((e) => client.messages.some((m) => m[0] === 'OK' && m[1] === e.id && m[2] === true)),
    10000
  );
  assert.equal(burstAccepted, true, 'expected the whole burst to be accepted');

  const pastOldCeiling = Array.from({ length: 10 }, (_, i) => makeEvent({ content: `flood b${i}` }));
  for (const e of pastOldCeiling) client.ws.send(JSON.stringify(['EVENT', e]));
  assert.equal(await waitFor(() => limitedCount() >= 10, 5000), true, 'expected 10 rate-limited messages');
  await wait(150);
  assert.equal(client.ws.readyState, WebSocket.OPEN, 'the burst-scaled ceiling must allow more than 10 violations');
  assert.equal(closingNotice(), false, 'expected no flood close yet');

  // Keep flooding up to the ceiling; the connection must then be dropped.
  const beyondCeiling = Array.from({ length: 50 }, (_, i) => makeEvent({ content: `flood c${i}` }));
  for (const e of beyondCeiling) client.ws.send(JSON.stringify(['EVENT', e]));
  assert.equal(await closed, true, 'expected a sustained flood to be disconnected');
  assert.equal(closingNotice(), true, 'expected the flood-close NOTICE');

  // A flood close applies 5 strikes; AUTOBAN_STRIKES=5 means the address is
  // banned, so the next upgrade is refused before the handshake.
  assert.equal(await upgradeOutcome(realIp), 403, 'expected the flooding IP to be banned');

  await setupAdmin(adminPort);
  const bans = await adminFetch(adminPort, '/api/bans', { headers: { Authorization: adminAuth() } });
  assert.equal(bans.res.status, 200);
  const ban = bans.body.bans.find((b) => b.ip === '203.0.113.88');
  assert.ok(ban, 'expected the IP to be in the active ban list');
  assert.equal(ban.reason, 'message flooding');
  assert.equal(relay.alive(), true, 'server must survive a sustained flood');
});

test('limits concurrent connections per IP', async (t) => {
  const relay = await startRelay({ MAX_CONNECTIONS_PER_IP: '1' });
  t.after(() => relay.kill());

  const first = await connect();
  const second = await connect();
  const closed = new Promise((resolve) => {
    second.ws.on('close', () => resolve(true));
    setTimeout(() => resolve(false), 2000);
  });

  const gotNotice = await waitFor(() =>
    second.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('too many connections'))
  );
  assert.equal(gotNotice, true, 'expected NOTICE on per-IP cap rejection');
  assert.equal(await closed, true, 'expected per-IP rejected connection to be closed');
  assert.equal(relay.alive(), true, 'server must survive per-IP rejections');
  first.ws.close();
});

test('per-IP cap uses CF-Connecting-IP from a local proxy', async (t) => {
  const relay = await startRelay({ MAX_CONNECTIONS_PER_IP: '1' });
  t.after(() => relay.kill());

  // Two clients behind the same local proxy (this test connects from
  // loopback) with different real addresses each get their own slot.
  const a = await connect(PORT, { 'CF-Connecting-IP': '203.0.113.1' });
  const b = await connect(PORT, { 'CF-Connecting-IP': '203.0.113.2' });
  const welcomed = (c) => c.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('welcome'));
  assert.equal(await waitFor(() => welcomed(a) && welcomed(b)), true, 'expected both proxied clients to be accepted');

  // A second connection for the same real address hits the per-IP cap.
  const c = await connect(PORT, { 'CF-Connecting-IP': '203.0.113.1' });
  const capped = await waitFor(() => c.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('too many connections')));
  assert.equal(capped, true, 'expected the per-IP cap to apply to the real client address');

  // A malformed header falls back to the socket address.
  const d = await connect(PORT, { 'CF-Connecting-IP': 'not-an-ip' });
  const e = await connect(PORT, { 'CF-Connecting-IP': 'also bogus' });
  const eCapped = await waitFor(() => e.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('too many connections')));
  assert.equal(eCapped, true, 'expected malformed headers to share the socket address');
  for (const x of [a, b, c, d, e]) x.ws.close();
});

test('ignores CF-Connecting-IP when TRUST_CF_CONNECTING_IP is 0', async (t) => {
  const relay = await startRelay({ MAX_CONNECTIONS_PER_IP: '1', TRUST_CF_CONNECTING_IP: '0' });
  t.after(() => relay.kill());

  const a = await connect(PORT, { 'CF-Connecting-IP': '203.0.113.1' });
  await waitFor(() => a.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('welcome')));
  const b = await connect(PORT, { 'CF-Connecting-IP': '203.0.113.2' });
  const capped = await waitFor(() => b.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('too many connections')));
  assert.equal(capped, true, 'expected the header to be ignored');
  a.ws.close();
  b.ws.close();
});

test('isPrivateAddress only trusts loopback and private ranges', () => {
  const { isPrivateAddress } = require('../dist/clientip.js');
  for (const ip of ['127.0.0.1', '::1', '::ffff:127.0.0.1', '10.1.2.3', '172.18.0.5', '::ffff:172.18.0.5', '192.168.1.10', 'fd00::1']) {
    assert.equal(isPrivateAddress(ip), true, ip);
  }
  for (const ip of ['8.8.8.8', '172.32.0.1', '203.0.113.1', '::ffff:8.8.8.8', '2606:4700::1', 'unknown']) {
    assert.equal(isPrivateAddress(ip), false, ip);
  }
});

test('rate limits new connections per IP and recovers after the bucket refills', async (t) => {
  const relay = await startRelay({ IP_CONNECT_RATE: '1', IP_CONNECT_BURST: '1' });
  t.after(() => relay.kill());

  // The readiness probe consumed the only token; keep retrying until the
  // bucket refills and we are accepted (this consumes it again).
  const first = await connectUntilWelcome();
  const second = await connect(); // must be rate limited
  const gotNotice = await waitFor(() =>
    second.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('connection rate limit'))
  );
  assert.equal(gotNotice, true, 'expected NOTICE on per-IP connection rate limit');
  first.ws.close();

  // After ~1s the bucket refills (rate 1/s) and a new connection is allowed.
  await wait(1200);
  const third = await connect();
  const welcome = await waitFor(() => third.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('welcome')));
  assert.equal(welcome, true, 'expected connection allowed after bucket refill');
  third.ws.close();
});

test('enforces the global connection cap across processes', async (t) => {
  const dbPath = path.join(TMP_DIR, `global-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.db`);
  const relayA = await startRelay({ MAX_CONNECTIONS: '1' }, { port: 7901, dbPath });
  const relayB = await startRelay({ MAX_CONNECTIONS: '1' }, { port: 7902, dbPath });
  t.after(async () => {
    await relayA.kill();
    await relayB.kill();
  });

  // Wait until relayA actually holds the single global slot before probing
  // relayB. A bare connect() only resolves on the socket opening, so under load
  // `a` could be turned away (a lingering readiness-probe lease still occupying
  // the slot, or the shared per-IP connect-rate bucket briefly empty) and never
  // hold the slot at all, leaving it free for relayB to accept.
  const a = await connectUntilWelcome(7901);
  const b = await connect(7902);
  const gotNotice = await waitFor(() =>
    b.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('max connections (global)'))
  );
  assert.equal(gotNotice, true, 'expected second process to reject when global cap is held');

  // Free the slot from relayA; relayB should then accept.
  a.ws.close();
  const b2 = await connectUntilWelcome(7902);
  assert.equal(relayB.alive(), true, 'second process must survive');
  b2.ws.close();
});

test('enforces the per-IP concurrent cap across processes', async (t) => {
  const dbPath = path.join(TMP_DIR, `perip-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.db`);
  const relayA = await startRelay({ MAX_CONNECTIONS: '100', MAX_CONNECTIONS_PER_IP: '1' }, { port: 7901, dbPath });
  const relayB = await startRelay({ MAX_CONNECTIONS: '100', MAX_CONNECTIONS_PER_IP: '1' }, { port: 7902, dbPath });
  t.after(async () => {
    await relayA.kill();
    await relayB.kill();
  });

  // As above, make sure relayA actually holds the single per-IP slot before
  // probing relayB, so a connection turned away under load can't leave the slot
  // free and let relayB accept `b`.
  const a = await connectUntilWelcome(7901);
  const b = await connect(7902);
  const gotNotice = await waitFor(() =>
    b.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('too many connections'))
  );
  assert.equal(gotNotice, true, 'expected second process to reject when per-IP cap is held');

  // Free the per-IP slot from relayA; relayB should then accept.
  a.ws.close();
  const b2 = await connectUntilWelcome(7902);
  assert.equal(relayB.alive(), true, 'second process must survive');
  b2.ws.close();
});

test('shares the per-IP connection rate bucket across processes', async (t) => {
  const dbPath = path.join(TMP_DIR, `iperate-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.db`);
  const relayA = await startRelay({ IP_CONNECT_RATE: '1', IP_CONNECT_BURST: '1' }, { port: 7901, dbPath });
  const relayB = await startRelay({ IP_CONNECT_RATE: '1', IP_CONNECT_BURST: '1' }, { port: 7902, dbPath });
  t.after(async () => {
    await relayA.kill();
    await relayB.kill();
  });

  // The readiness probes consumed the shared tokens; retry until the bucket
  // refills and process A accepts us (consuming the token again).
  const a = await connectUntilWelcome(7901);
  const b = await connect(7902); // must be rate limited by the other process's bucket
  const gotNotice = await waitFor(() =>
    b.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('connection rate limit'))
  );
  assert.equal(gotNotice, true, 'expected shared per-IP rate bucket to reject');
  a.ws.close();

  // After ~1s the shared bucket refills (rate 1/s) and a new connection works.
  await wait(1200);
  const c = await connectUntilWelcome(7902);
  assert.equal(relayB.alive(), true, 'second process must survive');
  c.ws.close();
});

test('CLOSE removes a subscription and unknown verbs get a NOTICE', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  client.ws.send(JSON.stringify(['REQ', 'temp', { kinds: [1] }]));
  await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'temp'));
  client.ws.send(JSON.stringify(['CLOSE', 'temp']));

  client.ws.send(JSON.stringify(['BOGUS', 'x']));
  const gotNotice = await waitFor(() => noticesOf(client.messages).some((n) => n.includes('unknown message type')));
  assert.equal(gotNotice, true, 'expected NOTICE for unknown verb');
  client.ws.close();
});

test('pings idle clients and drops ones that do not answer', async (t) => {
  const relay = await startRelay({ WS_PING_INTERVAL_MS: '300' });
  t.after(() => relay.kill());

  // A normal client auto-answers pings and must survive several rounds.
  const responsive = await connect();

  // A client that does not answer pings (autoPong disabled) must be dropped.
  const silent = new WebSocket(`ws://127.0.0.1:${PORT}`, { autoPong: false });
  await new Promise((resolve, reject) => {
    silent.on('open', resolve);
    silent.on('error', reject);
  });
  const silentClosed = new Promise((resolve) => {
    silent.on('close', () => resolve(true));
    setTimeout(() => resolve(false), 3000);
  });

  // With a 300ms ping interval, the silent client misses one ping and is
  // terminated on the next round; the responsive one keeps ponging.
  await wait(1200);
  assert.equal(await silentClosed, true, 'expected unresponsive client to be terminated');
  assert.equal(relay.alive(), true, 'server must survive dropped clients');
  assert.equal(responsive.ws.readyState, WebSocket.OPEN, 'expected responsive client to stay connected');

  responsive.ws.close();
});

// ---------------------------------------------------------------------------
// Admin panel API
// ---------------------------------------------------------------------------

// Each relay process gets its own admin port so parallel relay instances
// (e.g. the cross-process tests) never fight over a fixed port.
let adminPortCounter = 8100;
const nextAdminPort = () => adminPortCounter++;

async function adminFetch(port, pathname, opts = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${pathname}`, opts);
  const body = await res.json().catch(() => ({}));
  return { res, body };
}

const ADMIN_USER = 'admin';
const ADMIN_PASS = 'passw0rd';
const adminAuth = () => 'Basic ' + Buffer.from(`${ADMIN_USER}:${ADMIN_PASS}`).toString('base64');

// First-run setup: create the admin account, which unlocks the panel API.
async function setupAdmin(port) {
  const res = await fetch(`http://127.0.0.1:${port}/api/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: ADMIN_USER, password: ADMIN_PASS }),
  });
  assert.equal(res.status, 200, 'expected admin setup to succeed');
}

test('admin API: first-run setup gates access and persists the account in the DB', async (t) => {
  const adminPort = nextAdminPort();
  // keepDbFiles so the mid-test restart below sees the same database.
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) }, { keepDbFiles: true });
  t.after(() => relay.kill());

  // Fresh relay: setup required, everything else locked.
  const status = await adminFetch(adminPort, '/api/status');
  assert.equal(status.body.setupRequired, true);
  const locked = await adminFetch(adminPort, '/api/settings');
  assert.equal(locked.res.status, 401, 'expected 401 before an account exists');

  // Weak password is rejected.
  const weak = await adminFetch(adminPort, '/api/setup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'a', password: 'short' }),
  });
  assert.equal(weak.res.status, 400);
  assert.ok(weak.body.errors.length > 0, 'expected validation errors');

  // Valid setup unlocks the API with the created credentials.
  await setupAdmin(adminPort);
  const after = await adminFetch(adminPort, '/api/status');
  assert.equal(after.body.setupRequired, false);

  const anon = await adminFetch(adminPort, '/api/settings');
  assert.equal(anon.res.status, 401, 'expected 401 without credentials after setup');
  const wrong = await adminFetch(adminPort, '/api/settings', {
    headers: { Authorization: 'Basic ' + Buffer.from('admin:wrongpass').toString('base64') },
  });
  assert.equal(wrong.res.status, 401, 'expected 401 with wrong password');
  const ok = await adminFetch(adminPort, '/api/settings', { headers: { Authorization: adminAuth() } });
  assert.equal(ok.res.status, 200, 'expected 200 with correct credentials');

  // Setup cannot be repeated.
  const again = await adminFetch(adminPort, '/api/setup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: ADMIN_USER, password: ADMIN_PASS }),
  });
  assert.equal(again.res.status, 409, 'expected 409 when already configured');

  // The account survives a relay restart (it lives in the DB).
  const dbPath = relay.dbPath;
  await relay.kill(); // keepDbFiles keeps the database so the restart sees it
  const restarted = await startRelay({ ADMIN_PORT: String(adminPort) }, { dbPath, keepDbFiles: true });
  t.after(() => restarted.kill());
  const afterRestart = await adminFetch(adminPort, '/api/settings', { headers: { Authorization: adminAuth() } });
  assert.equal(afterRestart.res.status, 200, 'expected credentials to persist across restart');

  // Clean up the kept database explicitly. Kill first so the files are not
  // locked by the still-running process (Windows refuses to delete them).
  await restarted.kill();
  for (const file of [dbPath, dbPath + '-wal', dbPath + '-shm']) {
    fs.rmSync(file, { force: true });
  }
});

test('admin API: reads settings, applies changes to enforcement, rejects invalid values', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);
  const headers = { Authorization: adminAuth() };

  const got = await adminFetch(adminPort, '/api/settings', { headers });
  assert.equal(got.res.status, 200);
  assert.equal(got.body.values.MAX_CONNECTIONS, '100');
  assert.ok(Array.isArray(got.body.defs) && got.body.defs.length > 0, 'expected setting definitions');

  // Invalid value -> 400 with a field error, nothing applied.
  const bad = await adminFetch(adminPort, '/api/settings', {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ values: { MAX_CONNECTIONS: 'not-a-number' } }),
  });
  assert.equal(bad.res.status, 400);
  assert.ok(bad.body.errors.MAX_CONNECTIONS, 'expected a validation error for the bad value');

  // A valid update is applied immediately: cap of 1 rejects the 2nd client.
  const ok = await adminFetch(adminPort, '/api/settings', {
    method: 'PUT',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ values: { MAX_CONNECTIONS: '1' } }),
  });
  assert.equal(ok.res.status, 200);

  const first = await connect();
  const second = await connect();
  const gotNotice = await waitFor(() => second.messages.some((m) => m[0] === 'NOTICE'));
  assert.equal(gotNotice, true, 'expected rejected connection after lowering MAX_CONNECTIONS');
  assert.equal(relay.alive(), true, 'server must survive admin-driven limit changes');
  first.ws.close();
});

test('admin API: stats endpoint reflects connections and stored events', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  const client = await connect();
  const event = makeEvent();
  client.ws.send(JSON.stringify(['EVENT', event]));
  await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id && m[2] === true));

  const got = await adminFetch(adminPort, '/api/stats', { headers: { Authorization: adminAuth() } });
  assert.equal(got.res.status, 200);
  assert.ok(got.body.connections >= 1, 'stats should count the open connection');
  assert.ok(got.body.events >= 1, 'stats should count the stored event');
  assert.equal(typeof got.body.version, 'string', 'expected a version string');
  client.ws.close();
});

test('admin API: stats stream pushes an initial frame and updates on connection changes', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  // The stream is behind the same auth as the rest of the panel API.
  const locked = await fetch(`http://127.0.0.1:${adminPort}/api/stats/stream`);
  assert.equal(locked.status, 401, 'expected 401 without credentials');

  const res = await fetch(`http://127.0.0.1:${adminPort}/api/stats/stream`, {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') ?? '', /text\/event-stream/);

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  async function nextFrame(timeoutMs = 4000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const idx = buffer.indexOf('\n\n');
      if (idx !== -1) {
        const frame = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        return frame;
      }
      const { done, value } = await reader.read();
      if (done) return null;
      buffer += decoder.decode(value, { stream: true });
    }
    return null;
  }

  const parseStats = (frame) => JSON.parse(frame.split('data: ')[1]);

  // Initial frame reflects the current (empty) connection state.
  const initial = await nextFrame();
  assert.ok(initial && initial.startsWith('event: stats'), 'expected an initial stats frame');
  assert.equal(parseStats(initial).connections, 0);

  // Opening a relay connection pushes an updated frame immediately.
  const client = await connect();
  const opened = await nextFrame();
  assert.ok(opened, 'expected a stats frame after a connection opens');
  assert.ok(parseStats(opened).connections >= 1, 'expected connections to be counted');

  // Closing it pushes again.
  client.ws.close();
  const closed = await nextFrame();
  assert.ok(closed, 'expected a stats frame after a connection closes');
  assert.equal(parseStats(closed).connections, 0);

  try { await reader.cancel(); } catch { /* best-effort */ }
});

test('admin API: a burst of stored events is coalesced into stats frames with the latest counts', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    RATE_LIMIT_MESSAGES: '100000',
    RATE_LIMIT_BURST: '100000',
  });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  const res = await fetch(`http://127.0.0.1:${adminPort}/api/stats/stream`, {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') ?? '', /text\/event-stream/);

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  async function nextStats(timeoutMs = 4000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const idx = buffer.indexOf('\n\n');
      if (idx !== -1) {
        const frame = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        if (frame.startsWith('event: stats')) return JSON.parse(frame.split('data: ')[1]);
        continue; // keepalive comment
      }
      const { done, value } = await reader.read();
      if (done) return null;
      buffer += decoder.decode(value, { stream: true });
    }
    return null;
  }

  const initial = await nextStats();
  assert.ok(initial, 'expected an initial stats frame');
  assert.equal(initial.events, 0, 'expected an empty database');

  // The relay coalesces stats frames inside this window (src/admin.ts); read it
  // from the built file the relay actually runs so the bound tracks the code.
  const windowMatch = /STATS_BROADCAST_INTERVAL_MS\s*=\s*(\d+)/.exec(
    fs.readFileSync(path.join(__dirname, '..', 'dist', 'admin.js'), 'utf8')
  );
  assert.ok(windowMatch, 'expected the stats coalescing window in dist/admin.js');
  const coalesceWindowMs = parseInt(windowMatch[1], 10);

  // Store a burst of events while the stream is open. The events are sent in
  // small batches across separate event-loop turns (a few hundred ms, i.e. a
  // few coalescing windows), so an uncoalesced implementation pushes one frame
  // per batch/event while the coalesced relay pushes roughly one per window.
  const client = await connect();
  const burst = Array.from({ length: 60 }, (_, i) => makeEvent({ content: `coalesce ${i}` }));
  const burstStartedAt = Date.now();
  for (let i = 0; i < burst.length; i += 3) {
    for (const e of burst.slice(i, i + 3)) client.ws.send(JSON.stringify(['EVENT', e]));
    await wait(15);
  }
  const burstElapsedMs = Date.now() - burstStartedAt;
  const stored = await waitFor(
    () => burst.every((e) => client.messages.some((m) => m[0] === 'OK' && m[1] === e.id && m[2] === true)),
    15000
  );
  assert.equal(stored, true, 'expected every event to be stored');

  // Frame bound derived from the coalescing window and the burst's measured
  // span: at most one frame per window the burst spans, plus slack for a window
  // straddling its edges, the connection frame, and the trailing flush. A
  // zero window coalesces nothing, so it permits no frames at all.
  const windowsSpanned = coalesceWindowMs > 0 ? Math.ceil(burstElapsedMs / coalesceWindowMs) : 0;
  const frameBudget = coalesceWindowMs > 0 ? windowsSpanned + 3 : 0;
  assert.ok(
    frameBudget < burst.length / 2,
    `coalescing budget ${frameBudget} is not well below one frame per event`
  );

  // Read frames until one reports the final count. Coalescing needs about one
  // per window; a frame per batch or per event would need 20-60 and fail below.
  let frames = 0;
  let last = null;
  while (frames < burst.length) {
    const frame = await nextStats();
    assert.ok(frame, 'the stats stream ended before reporting the final count');
    frames += 1;
    last = frame;
    if (frame.events >= burst.length) break;
  }
  assert.ok(last, 'expected at least one stats frame');
  assert.equal(last.events, burst.length, 'expected the frame to carry the latest event count');
  assert.ok(last.connections >= 1, 'expected the frame to carry the live connection count');
  assert.ok(
    frames <= frameBudget,
    `expected at most ${frameBudget} coalesced stats frames (window ${coalesceWindowMs} ms over ${burstElapsedMs} ms), got ${frames} for ${burst.length} events`
  );

  try { await reader.cancel(); } catch { /* best-effort */ }
  client.ws.close();
});

test('a paused client cannot make the relay buffer a large REQ result set', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    RATE_LIMIT_MESSAGES: '100000',
    RATE_LIMIT_BURST: '100000',
  });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  async function sendBufferBytes() {
    const res = await fetch(`http://127.0.0.1:${adminPort}/metrics`);
    const match = /^relay_ws_send_buffer_bytes (\d+)$/m.exec(await res.text());
    assert.ok(match, 'expected the send-buffer metric on /metrics');
    return parseInt(match[1], 10);
  }

  // LocaPeer stores images and files inline, so a catch-up result set is large:
  // 160 events of ~64 KB each (~10 MB) stands in for a few hundred DMs.
  const publisher = await connect();
  const body = 'x'.repeat(64 * 1024);
  const events = Array.from({ length: 160 }, (_, i) =>
    makeEvent({ kind: 1040, content: `${i}:${body}` })
  );
  for (const e of events) publisher.ws.send(JSON.stringify(['EVENT', e]));
  const stored = await waitFor(
    () => events.every((e) => publisher.messages.some((m) => m[0] === 'OK' && m[1] === e.id && m[2] === true)),
    20000
  );
  assert.equal(stored, true, 'expected every event to be stored');

  // Ask for all of them, then stop reading: without backpressure the relay
  // queues the whole result set in its own heap.
  const slow = await connect();
  const socket = slow.ws._socket;
  assert.ok(socket, 'expected the underlying TCP socket');
  socket.pause();
  slow.ws.send(JSON.stringify(['REQ', 'slow', { kinds: [1040], limit: 1000 }]));

  let peak = 0;
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline) {
    peak = Math.max(peak, await sendBufferBytes());
    await wait(50);
  }
  const queued = events.reduce((n, e) => n + Buffer.byteLength(JSON.stringify(e)), 0);
  assert.ok(peak > 0, 'expected the relay to report queued bytes for a paused client');
  assert.ok(
    peak < queued / 4,
    `expected backpressure to hold the send buffer far below the ${queued}-byte result set, saw ${peak}`
  );

  // A write while the stream's cursor is paused must not break either side.
  const lateEvent = makeEvent({ content: 'written mid-stream' });
  publisher.ws.send(JSON.stringify(['EVENT', lateEvent]));
  const lateStored = await waitFor(
    () => publisher.messages.some((m) => m[0] === 'OK' && m[1] === lateEvent.id && m[2] === true),
    5000
  );
  assert.equal(lateStored, true, 'a write during a paused stream failed');

  // The paused stream must not block other clients.
  const other = await connect();
  other.ws.send(JSON.stringify(['REQ', 'other', { limit: 1 }]));
  const answered = await waitFor(
    () => other.messages.some((m) => m[0] === 'EOSE' && m[1] === 'other'),
    3000
  );
  assert.equal(answered, true, 'a paused stream blocked another client');
  other.ws.close();

  // Resuming delivers the whole result set: backpressure must not drop events.
  socket.resume();
  const complete = await waitFor(
    () =>
      slow.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'slow').length === events.length &&
      slow.messages.some((m) => m[0] === 'EOSE' && m[1] === 'slow'),
    20000
  );
  assert.equal(complete, true, 'expected the paused stream to finish after resuming');
  slow.ws.close();
  publisher.ws.close();
});

test('a paused client with several subscriptions cannot retain a page each', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    RATE_LIMIT_MESSAGES: '100000',
    RATE_LIMIT_BURST: '100000',
  });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  async function retainedBytes() {
    const res = await fetch(`http://127.0.0.1:${adminPort}/metrics`);
    const match = /^relay_req_retained_bytes (\d+)$/m.exec(await res.text());
    assert.ok(match, 'expected the retained-bytes metric on /metrics');
    return parseInt(match[1], 10);
  }

  // LocaPeer DM-sized events: a per-stream row budget would let these eight
  // paused streams retain ~72 MB (and a max-size row budget even more), so the
  // connection's budget has to be denominated in bytes.
  const publisher = await connect();
  const body = 'y'.repeat(300 * 1024);
  const events = Array.from({ length: 30 }, (_, i) =>
    makeEvent({ kind: 1040, content: `${i}:${body}` })
  );
  for (const e of events) publisher.ws.send(JSON.stringify(['EVENT', e]));
  const stored = await waitFor(
    () => events.every((e) => publisher.messages.some((m) => m[0] === 'OK' && m[1] === e.id && m[2] === true)),
    20000
  );
  assert.equal(stored, true, 'expected every event to be stored');

  // Many subscriptions, one reader: each stream fetches a page and holds it
  // until the client drains, so the connection must split one byte budget
  // between them instead of retaining a full page per subscription.
  const SUBS = 8;
  const slow = await connect();
  const socket = slow.ws._socket;
  assert.ok(socket, 'expected the underlying TCP socket');
  socket.pause();
  for (let i = 0; i < SUBS; i++) {
    slow.ws.send(JSON.stringify(['REQ', `slow-${i}`, { kinds: [1040], limit: 1000 }]));
  }

  let peak = 0;
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline) {
    peak = Math.max(peak, await retainedBytes());
    await wait(50);
  }
  const totalBytes = events.reduce((n, e) => n + Buffer.byteLength(JSON.stringify(e)), 0);
  assert.ok(peak > 0, 'expected the paused subscriptions to hold fetched pages');
  // The 2 MiB budget, plus at least one event for each further paused stream.
  assert.ok(
    peak < 5 * 1024 * 1024,
    `expected the connection to hold a few MB across ${SUBS} paused streams, saw ${peak} bytes`
  );
  assert.ok(
    peak < totalBytes / 2,
    `expected far less than the ${totalBytes}-byte result set per subscription, saw ${peak} bytes`
  );

  // Resuming delivers every subscription in full: the shared budget must not
  // drop or truncate events.
  socket.resume();
  const complete = await waitFor(() => {
    const counts = new Array(SUBS).fill(0);
    const eose = new Array(SUBS).fill(false);
    for (const m of slow.messages) {
      if (typeof m[1] !== 'string' || !m[1].startsWith('slow-')) continue;
      const i = Number(m[1].slice('slow-'.length));
      if (m[0] === 'EVENT') counts[i] += 1;
      else if (m[0] === 'EOSE') eose[i] = true;
    }
    return counts.every((n) => n === events.length) && eose.every(Boolean);
  }, 30000);
  assert.equal(complete, true, 'expected every subscription to finish after resuming');

  // The held pages are released once the streams finish.
  let remaining = null;
  const drainDeadline = Date.now() + 3000;
  while (Date.now() < drainDeadline) {
    remaining = await retainedBytes();
    if (remaining === 0) break;
    await wait(50);
  }
  assert.equal(remaining, 0, 'expected the finished streams to release their pages');

  slow.ws.close();
  publisher.ws.close();
});

test('a mixed-size filter cannot fetch a page of huge events after a page of small ones', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    RATE_LIMIT_MESSAGES: '100000',
    RATE_LIMIT_BURST: '100000',
  });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  async function retainedBytes() {
    const res = await fetch(`http://127.0.0.1:${adminPort}/metrics`);
    const match = /^relay_req_retained_bytes (\d+)$/m.exec(await res.text());
    assert.ok(match, 'expected the retained-bytes metric on /metrics');
    return parseInt(match[1], 10);
  }

  // One filter, two very different event sizes: the newest 80 events are tiny
  // and the 60 older ones are ~400 KB, so a page sized from the previous page's
  // average would fetch a page of huge events and hold ~24 MB.
  const publisher = await connect();
  const now = Math.floor(Date.now() / 1000);
  const small = Array.from({ length: 80 }, (_, i) =>
    makeEvent({ kind: 1, createdAt: now, content: `small ${i}` })
  );
  const bigBody = 'z'.repeat(400 * 1024);
  const huge = Array.from({ length: 60 }, (_, i) =>
    makeEvent({ kind: 1, createdAt: now - 60, content: `big ${i}:${bigBody}` })
  );
  const all = [...small, ...huge];
  for (const e of all) publisher.ws.send(JSON.stringify(['EVENT', e]));
  const stored = await waitFor(
    () => all.every((e) => publisher.messages.some((m) => m[0] === 'OK' && m[1] === e.id && m[2] === true)),
    30000
  );
  assert.equal(stored, true, 'expected every event to be stored');

  const SUBS = 3;
  const slow = await connect();
  const socket = slow.ws._socket;
  assert.ok(socket, 'expected the underlying TCP socket');
  socket.pause();
  for (let i = 0; i < SUBS; i++) {
    slow.ws.send(JSON.stringify(['REQ', `mix-${i}`, { kinds: [1], limit: 1000 }]));
  }

  let peak = 0;
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    peak = Math.max(peak, await retainedBytes());
    await wait(50);
  }
  const hugeBytes = huge.reduce((n, e) => n + Buffer.byteLength(JSON.stringify(e)), 0);
  assert.ok(peak > 0, 'expected the paused subscriptions to hold fetched pages');
  assert.ok(
    peak < 5 * 1024 * 1024,
    `expected the mixed page to stay within a few MB, saw ${peak} bytes against ${hugeBytes} bytes of huge events`
  );

  // Resuming still delivers everything: fitting pages by size must not drop rows.
  socket.resume();
  const complete = await waitFor(() => {
    const counts = new Array(SUBS).fill(0);
    const eose = new Array(SUBS).fill(false);
    for (const m of slow.messages) {
      if (typeof m[1] !== 'string' || !m[1].startsWith('mix-')) continue;
      const i = Number(m[1].slice('mix-'.length));
      if (m[0] === 'EVENT') counts[i] += 1;
      else if (m[0] === 'EOSE') eose[i] = true;
    }
    return counts.every((n) => n === all.length) && eose.every(Boolean);
  }, 30000);
  assert.equal(complete, true, 'expected every subscription to finish after resuming');

  slow.ws.close();
  publisher.ws.close();
});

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

test('admin API: serves the panel with a strict CSP and no-store caching', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());

  const res = await fetch(`http://127.0.0.1:${adminPort}/`);
  const html = await res.text();
  const csp = res.headers.get('content-security-policy') ?? '';

  assert.equal(res.headers.get('cache-control'), 'no-store', 'expected no-store on the page');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.match(res.headers.get('x-content-type-options') ?? '', /nosniff/);

  const nonceMatch = /script-src 'nonce-([^']+)'/.exec(csp);
  assert.ok(nonceMatch, 'expected a nonce-based script-src in the CSP');
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(csp, /object-src 'none'/);
  assert.ok(html.includes(`nonce="${nonceMatch[1]}"`), 'expected the same nonce on the inline script');
  assert.ok(html.includes('<style nonce='), 'expected the nonce on the inline style');
  assert.ok(!html.includes('__CSP_NONCE__'), 'expected the placeholder to be replaced');

  // API responses are no-store too.
  const api = await fetch(`http://127.0.0.1:${adminPort}/api/status`);
  assert.equal(api.headers.get('cache-control'), 'no-store', 'expected no-store on API responses');
});

test('admin API: saving the tunnel token writes tunnel.env next to the database', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  const envPath = path.join(path.dirname(relay.dbPath), 'tunnel.env');
  fs.rmSync(envPath, { force: true }); // clear leftovers from previous runs
  assert.equal(fs.existsSync(envPath), false, 'tunnel.env should not exist before saving a token');

  const ok = await adminFetch(adminPort, '/api/settings', {
    method: 'PUT',
    headers: { Authorization: adminAuth(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ values: { TUNNEL_TOKEN: 'tok-123' } }),
  });
  assert.equal(ok.res.status, 200);
  assert.match(fs.readFileSync(envPath, 'utf8'), /TUNNEL_TOKEN=tok-123/);
});

test('admin API: audit log redacts secret settings', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  const ok = await adminFetch(adminPort, '/api/settings', {
    method: 'PUT',
    headers: { Authorization: adminAuth(), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      values: {
        TUNNEL_TOKEN: 'tok-secret-value',
        BANLIST_TOKEN: 'ban-secret-value',
        RELAY_NAME: 'Audit Relay',
      },
    }),
  });
  assert.equal(ok.res.status, 200);

  const audit = await adminFetch(adminPort, '/api/audit', { headers: { Authorization: adminAuth() } });
  assert.equal(audit.res.status, 200);
  const change = audit.body.entries.find((e) => e.action === 'settings_change');
  assert.ok(change, 'expected a settings_change audit entry');

  const detail = change.detail;
  assert.equal(detail.includes('tok-secret-value'), false, 'tunnel token must not be logged');
  assert.equal(detail.includes('ban-secret-value'), false, 'ban list token must not be logged');
  assert.equal((detail.match(/\[redacted\]/g) || []).length, 2, 'expected both secrets to be redacted');
  assert.equal(detail.includes('Audit Relay'), true, 'non-secret settings stay readable');
});

test('admin API: health endpoint is unauthenticated and reflects live state', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());

  // Works before an admin account exists and without credentials - it is a
  // liveness probe for Docker healthchecks and uptime monitors.
  const before = await adminFetch(adminPort, '/api/health');
  assert.equal(before.res.status, 200, 'expected 200 without auth');
  assert.equal(before.body.ok, true);
  assert.equal(typeof before.body.version, 'string');
  assert.equal(typeof before.body.connections, 'number');
  assert.equal(typeof before.body.events, 'number');

  // The database must answer a query, so events are real (not a stub).
  const client = await connect();
  const event = makeEvent();
  client.ws.send(JSON.stringify(['EVENT', event]));
  await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id && m[2] === true));

  const after = await adminFetch(adminPort, '/api/health');
  assert.ok(after.body.connections >= 1, 'health should count the open connection');
  assert.ok(after.body.events >= 1, 'health should count the stored event');
  client.ws.close();
});

test('admin API: failed logins lock the IP out of the panel', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  const wrong = { Authorization: 'Basic ' + Buffer.from('admin:wrongpass').toString('base64') };
  const statuses = [];
  for (let i = 0; i < 5; i++) {
    const res = await fetch(`http://127.0.0.1:${adminPort}/api/settings`, { headers: wrong });
    statuses.push(res.status);
  }
  assert.deepEqual(statuses, [401, 401, 401, 401, 401], 'expected five rejected attempts');

  // The sixth request is locked out before credentials are even checked, so
  // even the correct password gets a 429 with Retry-After.
  const locked = await fetch(`http://127.0.0.1:${adminPort}/api/settings`, {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(locked.status, 429, 'expected 429 once the IP is locked out');
  assert.ok(Number(locked.headers.get('retry-after')) > 0, 'expected a Retry-After header');

  // The relay itself is unaffected by the lockout.
  assert.equal(relay.alive(), true);
});

// ---------------------------------------------------------------------------
// Auto-ban
// ---------------------------------------------------------------------------

// Resolves with 'open' or the HTTP status the relay refused the upgrade with.
function upgradeOutcome(headers = {}) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}`, { headers });
    ws.on('open', () => { ws.close(); resolve('open'); });
    ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
    ws.on('error', () => {});
  });
}

function sendBadEvents(client, n) {
  for (let i = 0; i < n; i++) {
    const event = makeEvent({ content: `bad ${i}` });
    event.content = 'tampered'; // id no longer matches
    client.ws.send(JSON.stringify(['EVENT', event]));
  }
}

test('auto-ban: repeated invalid events ban the IP, list it, and admin can unban', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort), AUTOBAN_STRIKES: '3' });
  t.after(() => relay.kill());
  const bad = { 'CF-Connecting-IP': '203.0.113.50' };

  const client = await connect(PORT, bad);
  const closed = new Promise((resolve) => {
    client.ws.on('close', () => resolve(true));
    setTimeout(() => resolve(false), 3000);
  });
  sendBadEvents(client, 3);
  assert.equal(await closed, true, 'expected the banned client to be disconnected');

  assert.equal(await upgradeOutcome(bad), 403, 'expected banned IP to be refused at upgrade');
  assert.equal(await upgradeOutcome({ 'CF-Connecting-IP': '203.0.113.51' }), 'open', 'other IPs unaffected');

  const list = await (await fetch(`http://127.0.0.1:${adminPort}/api/banlist.txt`)).text();
  assert.equal(list, '203.0.113.50\n');

  await setupAdmin(adminPort);
  const auth = { Authorization: adminAuth() };
  const bans = await adminFetch(adminPort, '/api/bans', { headers: auth });
  assert.equal(bans.body.bans.length, 1);
  assert.equal(bans.body.bans[0].ip, '203.0.113.50');
  assert.equal(bans.body.bans[0].reason, 'invalid events');
  assert.ok(bans.body.bans[0].expiresAt > Date.now());

  const del = await adminFetch(adminPort, '/api/bans/' + encodeURIComponent('203.0.113.50'), { method: 'DELETE', headers: auth });
  assert.equal(del.res.status, 200);
  assert.equal(await upgradeOutcome(bad), 'open', 'expected unbanned IP to connect again');
  const after = await (await fetch(`http://127.0.0.1:${adminPort}/api/banlist.txt`)).text();
  assert.equal(after, '');
});

test('auto-ban: never bans loopback/private addresses or when disabled', async (t) => {
  const relay = await startRelay({ AUTOBAN_STRIKES: '2' });
  t.after(() => relay.kill());

  // No CF header: the client is loopback, which must never be banned (behind
  // the tunnel that would be the cloudflared container, i.e. everyone).
  const local = await connect();
  sendBadEvents(local, 5);
  await waitFor(() => local.messages.filter((m) => m[0] === 'OK').length >= 5);
  assert.equal(local.ws.readyState, WebSocket.OPEN, 'loopback client must stay connected');
  assert.equal(await upgradeOutcome(), 'open');
  local.ws.close();

  const off = await startRelay({ AUTOBAN_STRIKES: '2', AUTOBAN_ENABLED: '0' }, { port: 7903 });
  t.after(() => off.kill());
  const ws = await connect(7903, { 'CF-Connecting-IP': '203.0.113.60' });
  sendBadEvents(ws, 5);
  await waitFor(() => ws.messages.filter((m) => m[0] === 'OK').length >= 5);
  assert.equal(ws.ws.readyState, WebSocket.OPEN, 'auto-ban disabled: client must stay connected');
  ws.ws.close();
});

test('auto-ban: ban list honours BANLIST_TOKEN and metrics count bans', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort), AUTOBAN_STRIKES: '1', BANLIST_TOKEN: 's3cret' });
  t.after(() => relay.kill());

  const client = await connect(PORT, { 'CF-Connecting-IP': '2001:db8::7' });
  sendBadEvents(client, 1);
  await wait(300);

  const noToken = await fetch(`http://127.0.0.1:${adminPort}/api/banlist.txt`);
  assert.equal(noToken.status, 403);
  const wrong = await fetch(`http://127.0.0.1:${adminPort}/api/banlist.txt?token=nope`);
  assert.equal(wrong.status, 403);
  const ok = await fetch(`http://127.0.0.1:${adminPort}/api/banlist.txt?token=s3cret`);
  assert.equal(ok.status, 200);
  assert.equal(await ok.text(), '2001:db8::7\n');

  const metrics = await (await fetch(`http://127.0.0.1:${adminPort}/metrics`)).text();
  assert.match(metrics, /relay_bans_active 1/);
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
  const shared = { RATE_LIMIT_MESSAGES: '100000', RATE_LIMIT_BURST: '100000' };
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
  const clientA = await connect(7904);
  const clientB = await connect(7905);
  assert.equal(
    await waitForMetric(adminA, 'relay_connections', (v) => v === 2), 2,
    "relay A should count relay B's connection"
  );
  assert.equal(
    await waitForMetric(adminB, 'relay_connections', (v) => v === 2), 2,
    "relay B should count relay A's connection"
  );
  assert.equal(
    await waitForMetric(adminA, 'relay_connections_seen_max', (v) => v >= 2), 2,
    'the connection peak should be shared between processes'
  );

  // Closing it must drop the fleet count as seen from the other process.
  clientB.ws.close();
  assert.equal(
    await waitForMetric(adminA, 'relay_connections', (v) => v === 1), 1,
    "relay A should see relay B's connection close"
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

  const slow = await connect(7905);
  assert.ok(slow.ws._socket, 'expected the underlying TCP socket');
  slow.ws._socket.pause();
  slow.ws.send(JSON.stringify(['REQ', 'cross', { kinds: [1040], limit: 1000 }]));

  // Relay A has no paused client and no queued events, so a non-zero value for
  // either gauge can only come from relay B's published stats.
  const remoteBuffered = await waitForMetric(adminA, 'relay_ws_send_buffer_bytes', (v) => v > 0);
  assert.ok(remoteBuffered > 0, "relay A should report relay B's queued send bytes");
  const remoteRetained = await waitForMetric(adminA, 'relay_req_retained_bytes', (v) => v > 0);
  assert.ok(remoteRetained > 0, "relay A should report relay B's retained REQ pages");

  clientA.ws.close();
  // The peer is paused, so a close handshake would never complete and ws would
  // keep the test process alive for its 30 s close timeout.
  slow.ws.terminate();
});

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

// ---------------------------------------------------------------------------
// NIP-01 replaceable and addressable events
// ---------------------------------------------------------------------------

test('replaceable and addressable events keep only the newest version', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const now = Math.floor(Date.now() / 1000);
  // Replaceable identity includes the author, so versions must share a key.
  const priv = randomBytes(32);
  const publish = async (event) => {
    const from = client.messages.length;
    client.ws.send(JSON.stringify(['EVENT', event]));
    await waitFor(() => client.messages.slice(from).some((m) => m[0] === 'OK' && m[1] === event.id));
    return client.messages.slice(from).find((m) => m[0] === 'OK' && m[1] === event.id);
  };

  // Kind 0 profile metadata: the newer version replaces the older one.
  const oldProfile = makeEvent({ kind: 0, createdAt: now - 10, priv, content: 'old profile' });
  assert.equal((await publish(oldProfile))[2], true);
  const newProfile = makeEvent({ kind: 0, createdAt: now, priv, content: 'new profile' });
  assert.equal((await publish(newProfile))[2], true);

  // An older version arriving late is refused, not stored next to it.
  const staleProfile = makeEvent({ kind: 0, createdAt: now - 5, priv, content: 'stale profile' });
  const staleOk = await publish(staleProfile);
  assert.equal(staleOk[2], false);
  assert.match(staleOk[3], /newer version/);

  // Addressable events replace within the same d tag and coexist across tags.
  const addrOld = makeEvent({ kind: 30000, createdAt: now - 10, priv, tags: [['d', 'settings']], content: 'v1' });
  assert.equal((await publish(addrOld))[2], true);
  const addrNew = makeEvent({ kind: 30000, createdAt: now, priv, tags: [['d', 'settings']], content: 'v2' });
  assert.equal((await publish(addrNew))[2], true);
  const addrOther = makeEvent({ kind: 30000, createdAt: now, priv, tags: [['d', 'other']], content: 'other' });
  assert.equal((await publish(addrOther))[2], true);

  // A created_at tie goes to the lowest id, whichever order they arrive in.
  const tie = now + 1;
  const tieA = makeEvent({ kind: 10000, createdAt: tie, priv, content: 'tie a' });
  const tieB = makeEvent({ kind: 10000, createdAt: tie, priv, content: 'tie b' });
  const [lowId, highId] = tieA.id < tieB.id ? [tieA, tieB] : [tieB, tieA];
  assert.equal((await publish(highId))[2], true);
  assert.equal((await publish(lowId))[2], true);
  const tieLost = await publish(highId);
  assert.equal(tieLost[2], false, 'the higher id must lose a created_at tie');

  client.ws.send(JSON.stringify(['REQ', 'versions', { kinds: [0, 10000, 30000] }]));
  assert.equal(
    await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'versions')),
    true,
    'expected EOSE'
  );
  const served = client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'versions').map((m) => m[2]);
  client.ws.close();

  assert.deepEqual(
    served.map((e) => e.id).sort(),
    [newProfile.id, lowId.id, addrNew.id, addrOther.id].sort(),
    'only the newest version of each identity may be served'
  );
});
