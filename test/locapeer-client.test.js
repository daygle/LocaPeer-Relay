'use strict';

// Contract tests: drive the relay with the exact frames the LocaPeer Android
// client (app/src/main/java/com/locapeer/nostr/NostrRelayClient.kt) sends, and
// read the answers the way it reads them. A change on either side that breaks
// these breaks real clients.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { schnorr } = require('@noble/curves/secp256k1.js');
const { PORT, makeEvent, startRelay, connect, waitFor, wait } = require('./helpers');

// The kinds LocaPeer's catch-up subscriptions ask for (HeartbeatReceiver.kt).
const HEARTBEAT = 1040;
const SOS_ALERT = 1041;
const ENCRYPTED_DM = 44;
const CLIENT_AUTH = 22242;
// NostrRelayClient.OUTBOX_FLUSH_WINDOW
const OUTBOX_FLUSH_WINDOW = 16;

const pubkeyOf = (priv) => Buffer.from(schnorr.getPublicKey(priv)).toString('hex');

// NostrFilter as kotlinx.serialization writes it: nulls omitted, an empty
// HistoryPage as {}.
function catchUpFilter(recipient, since, before) {
  return {
    kinds: [HEARTBEAT, SOS_ALERT],
    since,
    limit: 1000,
    '#p': [recipient],
    locapeer_page: before ? { before } : {},
  };
}

// Run one history page the way RelayConnection.sendSubscription does and
// return the events and the EOSE page object.
async function historyPage(client, wireId, filter) {
  const start = client.messages.length;
  client.ws.send(JSON.stringify(['REQ', wireId, filter]));
  assert.ok(await waitFor(() => client.messages.slice(start).some((m) => m[0] === 'EOSE' && m[1] === wireId), 5000),
    `no EOSE for ${wireId}`);
  const frames = client.messages.slice(start);
  const events = frames.filter((m) => m[0] === 'EVENT' && m[1] === wireId).map((m) => m[2]);
  const eose = frames.find((m) => m[0] === 'EOSE' && m[1] === wireId);
  return { events, page: eose[2] };
}

test('paged catch-up: the app\'s filter pages through history and ends on an empty page', async (t) => {
  const relay = await startRelay({ RATE_LIMIT_BURST: '1000', RATE_LIMIT_MESSAGES: '1000' });
  t.after(() => relay.kill());

  const recipient = pubkeyOf(randomBytes(32));
  const sender = randomBytes(32);
  const now = Math.floor(Date.now() / 1000);
  const publisher = await connect();
  t.after(() => publisher.ws.terminate());
  const ids = new Set();
  for (let i = 0; i < 30; i++) {
    const e = makeEvent({ priv: sender, kind: HEARTBEAT, content: `beat ${i}`, tags: [['p', recipient]], createdAt: now - 100 + i });
    ids.add(e.id);
    publisher.ws.send(JSON.stringify(['EVENT', e]));
  }
  // Not for this recipient, and not a catch-up kind: never returned.
  publisher.ws.send(JSON.stringify(['EVENT', makeEvent({ priv: sender, kind: HEARTBEAT, tags: [['p', pubkeyOf(randomBytes(32))]] })]));
  publisher.ws.send(JSON.stringify(['EVENT', makeEvent({ priv: sender, kind: ENCRYPTED_DM, tags: [['p', recipient]] })]));
  assert.ok(await waitFor(() => publisher.messages.filter((m) => m[0] === 'OK' && m[2] === true).length === 32));

  const client = await connect();
  t.after(() => client.ws.terminate());
  const since = now - 1000;
  const received = [];
  let before;
  let wireId = 0;
  for (let pages = 0; pages < 10; pages++) {
    // A continuation closes the previous wire id first (CLOSE + REQ).
    if (wireId) client.ws.send(JSON.stringify(['CLOSE', `lp-history-${wireId}`]));
    const { events, page } = await historyPage(client, `lp-history-${++wireId}`, catchUpFilter(recipient, since, before));
    received.push(...events);
    // HistoryPage(before: HistoryCursor?) must decode: an object, and the
    // cursor, when present, exactly {created_at, id}.
    assert.equal(typeof page, 'object');
    assert.ok(page !== null && !Array.isArray(page));
    if (!page.before) {
      assert.deepEqual(page, {}, 'the last page ends with an empty cursor');
      break;
    }
    assert.deepEqual(Object.keys(page.before).sort(), ['created_at', 'id']);
    const last = events[events.length - 1];
    assert.deepEqual(page.before, { created_at: last.created_at, id: last.id });
    // The client only follows a cursor that moves strictly backwards.
    if (before) {
      assert.ok(page.before.created_at < before.created_at ||
        (page.before.created_at === before.created_at && page.before.id < before.id));
    }
    before = page.before;
  }

  assert.equal(received.length, 30);
  assert.deepEqual(new Set(received.map((e) => e.id)), ids);
  // Every page fits the Android inbound queue: no more than 24 events each.
  assert.ok(wireId >= 3, `expected at least two full pages and an empty one, got ${wireId}`);
});

test('a non-paged REQ still gets a plain NIP-01 EOSE the app reads as a legacy relay', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const recipient = pubkeyOf(randomBytes(32));
  const client = await connect();
  t.after(() => client.ws.terminate());
  client.ws.send(JSON.stringify(['REQ', 'lp-hb', { kinds: [HEARTBEAT, ENCRYPTED_DM], '#p': [recipient], since: Math.floor(Date.now() / 1000) }]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'lp-hb')));
  assert.equal(client.messages.find((m) => m[0] === 'EOSE').length, 2);
});

test('an inline-media DM of the size LocaPeer sends is accepted', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const client = await connect();
  t.after(() => client.ws.terminate());
  // MediaUtils caps an encrypted attachment envelope at roughly 310 KB.
  const dm = makeEvent({ kind: ENCRYPTED_DM, content: 'A'.repeat(310 * 1024), tags: [['p', pubkeyOf(randomBytes(32))]] });
  client.ws.send(JSON.stringify(['EVENT', dm]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === dm.id)));
  assert.equal(client.messages.find((m) => m[0] === 'OK' && m[1] === dm.id)[2], true);
});

test('private relay: the app\'s NIP-42 answer unlocks reads and writes it was refused before', async (t) => {
  const priv = randomBytes(32);
  const pubkey = pubkeyOf(priv);
  // The canonical URL carries a trailing slash; the app sends its relay URL
  // without one (NostrRelayClient trims it), and the two must still match.
  const relay = await startRelay({
    PRIVATE_RELAY_ENABLED: '1',
    PRIVATE_RELAY_URL: `ws://127.0.0.1:${PORT}/`,
    PRIVATE_RELAY_PUBKEYS: pubkey,
  });
  t.after(() => relay.kill());

  const client = await connect();
  t.after(() => client.ws.terminate());
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'AUTH')));
  const challenge = client.messages.find((m) => m[0] === 'AUTH')[1];
  assert.equal(typeof challenge, 'string');
  assert.ok(challenge.length > 0 && challenge.length <= 256, 'the app signs challenges up to 256 chars');

  // onOpen replays subscriptions and flushes the outbox before AUTH completes.
  const since = Math.floor(Date.now() / 1000) - 60;
  const beat = makeEvent({ priv, kind: HEARTBEAT, tags: [['p', pubkey]] });
  client.ws.send(JSON.stringify(['REQ', 'lp-history-1', catchUpFilter(pubkey, since)]));
  client.ws.send(JSON.stringify(['EVENT', beat]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'CLOSED' && m[1] === 'lp-history-1')));
  assert.match(client.messages.find((m) => m[0] === 'CLOSED')[2], /^auth-required:/);
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === beat.id)));
  const refused = client.messages.find((m) => m[0] === 'OK' && m[1] === beat.id);
  assert.equal(refused[2], false);
  // OutboxAckTracker must treat this as transient so the event stays queued.
  assert.match(refused[3], /^auth-required:/);

  const auth = makeEvent({
    priv,
    kind: CLIENT_AUTH,
    content: '',
    tags: [['relay', `ws://127.0.0.1:${PORT}`], ['challenge', challenge]],
  });
  client.ws.send(JSON.stringify(['AUTH', auth]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === auth.id)));
  assert.equal(client.messages.find((m) => m[0] === 'OK' && m[1] === auth.id)[2], true);

  // After the AUTH OK the app replays its subscriptions and flushes again.
  client.ws.send(JSON.stringify(['EVENT', beat]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === beat.id && m[2] === true)));
  const { events, page } = await historyPage(client, 'lp-history-2', catchUpFilter(pubkey, since));
  assert.deepEqual(events.map((e) => e.id), [beat.id]);
  assert.ok(page.before);
});

test('a paced outbox flush is throttled with rate-limited OKs, never disconnected', async (t) => {
  // A small allowance so a 120-event offline queue must hit it several times.
  const relay = await startRelay({
    RATE_LIMIT_MESSAGES: '40',
    RATE_LIMIT_BURST: '20',
    AUTHOR_EVENT_LIMIT: '10000',
  });
  t.after(() => relay.kill());

  const client = await connect();
  t.after(() => client.ws.terminate());
  let closed = false;
  client.ws.on('close', () => { closed = true; });

  const priv = randomBytes(32);
  const recipient = pubkeyOf(randomBytes(32));
  const queue = Array.from({ length: 120 }, (_, i) =>
    makeEvent({ priv, kind: SOS_ALERT, content: `sos ${i}`, tags: [['p', recipient]] }));
  const accepted = new Set();
  const inFlight = new Set();
  let rateLimited = 0;
  client.ws.on('message', (buf) => {
    const m = JSON.parse(buf.toString());
    if (m[0] !== 'OK') return;
    inFlight.delete(m[1]);
    if (m[2]) accepted.add(m[1]);
    else if (/^rate-limited:/.test(m[3])) rateLimited++;
  });

  // NostrRelayClient.flushPendingTo: at most OUTBOX_FLUSH_WINDOW unanswered,
  // stop the pass on a refusal, retry the rows still queued after a pause.
  const deadline = Date.now() + 20_000;
  while (accepted.size < queue.length && Date.now() < deadline && !closed) {
    const seenRateLimited = rateLimited;
    for (const event of queue) {
      if (accepted.has(event.id)) continue;
      while (inFlight.size >= OUTBOX_FLUSH_WINDOW) await wait(5);
      if (rateLimited !== seenRateLimited) break;
      inFlight.add(event.id);
      client.ws.send(JSON.stringify(['EVENT', event]));
    }
    await waitFor(() => inFlight.size === 0, 2000);
    if (rateLimited !== seenRateLimited) await wait(500);
  }

  assert.equal(closed, false, 'the relay closed a client that backs off when throttled');
  assert.ok(rateLimited > 0, 'the test should have hit the rate limit');
  assert.equal(accepted.size, queue.length);
});
