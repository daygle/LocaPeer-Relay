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

// LocaPeer gift-wraps every event (NIP-59), so these are the only kinds it
// publishes or asks for (NostrEvent.kt, HeartbeatReceiver.kt).
const GIFT_WRAP = 1059;
const EPHEMERAL_GIFT_WRAP = 21059;
const CLIENT_AUTH = 22242;
// NostrRelayClient trims the trailing slash from the relay URL it signs.
const APP_RELAY_URL = `ws://127.0.0.1:${PORT}`;
// NostrRelayClient.OUTBOX_FLUSH_WINDOW
const OUTBOX_FLUSH_WINDOW = 16;

const pubkeyOf = (priv) => Buffer.from(schnorr.getPublicKey(priv)).toString('hex');

// A gift wrap as GiftWrap.wrap makes it: signed by a key made for that one
// event, tagged only with its recipient.
function giftWrap(recipient, { kind = GIFT_WRAP, content = 'sealed', createdAt } = {}) {
  return makeEvent({ priv: randomBytes(32), kind, content, tags: [['p', recipient]], createdAt });
}

// The app's live subscription (HeartbeatReceiver): wraps of both kinds to me.
function liveFilter(recipient, since) {
  return { kinds: [GIFT_WRAP, EPHEMERAL_GIFT_WRAP], '#p': [recipient], since };
}

// Answer the relay's NIP-42 challenge as RelayConnection.authenticate does, and
// wait for the OK.
async function authenticate(client, priv, relayUrl = APP_RELAY_URL) {
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'AUTH')), 'no AUTH challenge');
  const challenge = client.messages.filter((m) => m[0] === 'AUTH').at(-1)[1];
  const auth = makeEvent({
    priv,
    kind: CLIENT_AUTH,
    content: '',
    tags: [['relay', relayUrl], ['challenge', challenge]],
  });
  client.ws.send(JSON.stringify(['AUTH', auth]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === auth.id)));
  return client.messages.find((m) => m[0] === 'OK' && m[1] === auth.id);
}

// Connect, be refused a read of [recipient]'s wraps, and authenticate as them:
// the sequence the app goes through on every new socket.
async function connectAs(priv) {
  const client = await connect();
  const sinceNow = Math.floor(Date.now() / 1000);
  client.ws.send(JSON.stringify(['REQ', 'lp-live', liveFilter(pubkeyOf(priv), sinceNow)]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'CLOSED' && m[1] === 'lp-live')));
  const ok = await authenticate(client, priv);
  assert.equal(ok[2], true, `AUTH refused: ${ok[3]}`);
  return client;
}

// NostrFilter as kotlinx.serialization writes it: nulls omitted, an empty
// HistoryPage as {}.
function catchUpFilter(recipient, since, before) {
  return {
    kinds: [GIFT_WRAP],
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

  const recipientPriv = randomBytes(32);
  const recipient = pubkeyOf(recipientPriv);
  const now = Math.floor(Date.now() / 1000);
  const publisher = await connect();
  t.after(() => publisher.ws.terminate());
  const ids = new Set();
  for (let i = 0; i < 30; i++) {
    const e = giftWrap(recipient, { content: `wrap ${i}`, createdAt: now - 100 + i });
    ids.add(e.id);
    publisher.ws.send(JSON.stringify(['EVENT', e]));
  }
  // Not for this recipient, and an ephemeral wrap that is never stored.
  publisher.ws.send(JSON.stringify(['EVENT', giftWrap(pubkeyOf(randomBytes(32)))]));
  publisher.ws.send(JSON.stringify(['EVENT', giftWrap(recipient, { kind: EPHEMERAL_GIFT_WRAP })]));
  assert.ok(await waitFor(() => publisher.messages.filter((m) => m[0] === 'OK' && m[2] === true).length === 32));

  const client = await connectAs(recipientPriv);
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
  const priv = randomBytes(32);
  const client = await connectAs(priv);
  t.after(() => client.ws.terminate());
  client.ws.send(JSON.stringify(['REQ', 'lp-hb', liveFilter(pubkeyOf(priv), Math.floor(Date.now() / 1000))]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'lp-hb')));
  assert.equal(client.messages.find((m) => m[0] === 'EOSE').length, 2);
});

test('gift wraps reach only a connection authenticated as their recipient', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const priv = randomBytes(32);
  const recipient = pubkeyOf(priv);
  const since = Math.floor(Date.now() / 1000) - 60;

  // The app opens with its live REQ and is told to authenticate, with a challenge.
  const stranger = await connect();
  t.after(() => stranger.ws.terminate());
  stranger.ws.send(JSON.stringify(['REQ', 'lp-live', liveFilter(recipient, since)]));
  assert.ok(await waitFor(() => stranger.messages.some((m) => m[0] === 'CLOSED' && m[1] === 'lp-live')));
  assert.match(stranger.messages.find((m) => m[0] === 'CLOSED')[2], /^auth-required:/);
  assert.ok(stranger.messages.some((m) => m[0] === 'AUTH'));
  // Proving another key does not open someone else's wraps.
  assert.equal((await authenticate(stranger, randomBytes(32)))[2], true);
  stranger.ws.send(JSON.stringify(['REQ', 'lp-live-2', liveFilter(recipient, since)]));
  assert.ok(await waitFor(() => stranger.messages.some((m) => m[0] === 'CLOSED' && m[1] === 'lp-live-2')));
  // Filters that don't name both a wrap kind and the recipient are served,
  // but return none of the recipient's wraps.
  stranger.ws.send(JSON.stringify(['REQ', 'all-wraps', { kinds: [GIFT_WRAP, EPHEMERAL_GIFT_WRAP] }]));
  stranger.ws.send(JSON.stringify(['REQ', 'their-tags', { '#p': [recipient] }]));
  stranger.ws.send(JSON.stringify(['REQ', 'everything', {}]));
  assert.ok(await waitFor(() => stranger.messages.some((m) => m[0] === 'EOSE' && m[1] === 'everything')));

  const client = await connectAs(priv);
  t.after(() => client.ws.terminate());
  client.ws.send(JSON.stringify(['REQ', 'lp-live', liveFilter(recipient, since)]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'lp-live')));

  const publisher = await connect();
  t.after(() => publisher.ws.terminate());
  const stored = giftWrap(recipient);
  const ephemeral = giftWrap(recipient, { kind: EPHEMERAL_GIFT_WRAP });
  const other = giftWrap(pubkeyOf(randomBytes(32)));
  for (const e of [stored, ephemeral, other]) publisher.ws.send(JSON.stringify(['EVENT', e]));
  assert.ok(await waitFor(() => publisher.messages.filter((m) => m[0] === 'OK' && m[2] === true).length === 3));

  // Live: the recipient gets both of theirs.
  assert.ok(await waitFor(() => client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'lp-live').length === 2));
  assert.deepEqual(
    new Set(client.messages.filter((m) => m[0] === 'EVENT').map((m) => m[2].id)),
    new Set([stored.id, ephemeral.id]));
  // Stored: a new query returns the stored one.
  const { events } = await historyPage(client, 'lp-history-1', catchUpFilter(recipient, since));
  assert.deepEqual(events.map((e) => e.id), [stored.id]);

  // The stranger's wildcard subscriptions saw none of it, live or stored.
  await wait(200);
  stranger.ws.send(JSON.stringify(['REQ', 'everything-again', { '#p': [recipient] }]));
  assert.ok(await waitFor(() => stranger.messages.some((m) => m[0] === 'EOSE' && m[1] === 'everything-again')));
  assert.equal(stranger.messages.filter((m) => m[0] === 'EVENT').length, 0);
});

test('hidden gift wraps leave no trace in a stranger\'s results or history cursor', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const recipient = pubkeyOf(randomBytes(32));
  const now = Math.floor(Date.now() / 1000);
  const publisher = await connect();
  t.after(() => publisher.ws.terminate());
  // An ordinary event to the same key, older than the wraps.
  const plain = makeEvent({ tags: [['p', recipient]], createdAt: now - 50 });
  const wraps = [giftWrap(recipient, { createdAt: now - 10 }), giftWrap(recipient, { createdAt: now - 5 })];
  for (const e of [plain, ...wraps]) publisher.ws.send(JSON.stringify(['EVENT', e]));
  assert.ok(await waitFor(() => publisher.messages.filter((m) => m[0] === 'OK' && m[2] === true).length === 3));

  const stranger = await connect();
  t.after(() => stranger.ws.terminate());
  // No kinds, so no auth-required: the wraps must still not count.
  const paged = await historyPage(stranger, 'peek', { '#p': [recipient], since: 0, limit: 1, locapeer_page: {} });
  assert.deepEqual(paged.events.map((e) => e.id), [plain.id]);
  assert.deepEqual(paged.page.before, { created_at: plain.created_at, id: plain.id });
  const next = await historyPage(stranger, 'peek-2', { '#p': [recipient], since: 0, limit: 1, locapeer_page: { before: paged.page.before } });
  assert.deepEqual(next.events, []);
  assert.deepEqual(next.page, {});
  // A plain limit is filled by readable events only.
  const start = stranger.messages.length;
  stranger.ws.send(JSON.stringify(['REQ', 'newest', { '#p': [recipient], limit: 1 }]));
  assert.ok(await waitFor(() => stranger.messages.slice(start).some((m) => m[0] === 'EOSE' && m[1] === 'newest')));
  assert.deepEqual(stranger.messages.slice(start).filter((m) => m[0] === 'EVENT').map((m) => m[2].id), [plain.id]);
});

test('a NIP-42 proof must name the host the client connected to', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const priv = randomBytes(32);
  const client = await connect();
  t.after(() => client.ws.terminate());
  client.ws.send(JSON.stringify(['REQ', 'lp-live', liveFilter(pubkeyOf(priv), 0)]));
  const refused = await authenticate(client, priv, 'wss://another-relay.example');
  assert.equal(refused[2], false);
  assert.match(refused[3], /^invalid:/);
  // The same host with a path still names this relay.
  assert.equal((await authenticate(client, priv, `${APP_RELAY_URL}/`))[2], true);
});

test('with a canonical URL set, a proof must name that URL', async (t) => {
  const relay = await startRelay({ PRIVATE_RELAY_URL: 'wss://relay.example/' });
  t.after(() => relay.kill());
  const priv = randomBytes(32);
  const client = await connect();
  t.after(() => client.ws.terminate());
  client.ws.send(JSON.stringify(['REQ', 'lp-live', liveFilter(pubkeyOf(priv), 0)]));
  // The Host header is the client's to choose, so it proves nothing here.
  assert.equal((await authenticate(client, priv, APP_RELAY_URL))[2], false);
  assert.equal((await authenticate(client, priv, 'wss://relay.example'))[2], true);
});

test('gift-wrap reads can be opened to everyone, and AUTH is then declined', async (t) => {
  const relay = await startRelay({ GIFT_WRAP_READ_AUTH: '0' });
  t.after(() => relay.kill());
  const recipient = pubkeyOf(randomBytes(32));
  const client = await connect();
  t.after(() => client.ws.terminate());
  client.ws.send(JSON.stringify(['REQ', 'lp-live', liveFilter(recipient, 0)]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'lp-live')));
  const auth = makeEvent({ kind: CLIENT_AUTH, content: '', tags: [['relay', APP_RELAY_URL], ['challenge', 'x']] });
  client.ws.send(JSON.stringify(['AUTH', auth]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === auth.id)));
  assert.match(client.messages.find((m) => m[0] === 'OK' && m[1] === auth.id)[3], /does not require authentication/);
});

test('gift wraps spend the sending address\'s and the recipient\'s allowance, not the one-time key\'s', async (t) => {
  const relay = await startRelay({
    AUTHOR_EVENT_LIMIT: '3',
    AUTHOR_EVENT_WINDOW_SECONDS: '3600',
    TRUST_CF_CONNECTING_IP: '1',
  });
  t.after(() => relay.kill());
  const okFor = async (client, event) => {
    client.ws.send(JSON.stringify(['EVENT', event]));
    assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id)));
    return client.messages.find((m) => m[0] === 'OK' && m[1] === event.id);
  };

  // One address: a fresh key per wrap does not reset the count.
  const one = await connect(PORT, { 'cf-connecting-ip': '203.0.113.1' });
  t.after(() => one.ws.terminate());
  for (let i = 0; i < 3; i++) assert.equal((await okFor(one, giftWrap(pubkeyOf(randomBytes(32)))))[2], true);
  const capped = await okFor(one, giftWrap(pubkeyOf(randomBytes(32)), { kind: EPHEMERAL_GIFT_WRAP }));
  assert.equal(capped[2], false);
  assert.match(capped[3], /^rate-limited:/);

  // One recipient: spreading the wraps over addresses does not either.
  const target = pubkeyOf(randomBytes(32));
  const results = [];
  for (let i = 0; i < 4; i++) {
    const c = await connect(PORT, { 'cf-connecting-ip': `203.0.113.${10 + i}` });
    t.after(() => c.ws.terminate());
    results.push(await okFor(c, giftWrap(target)));
  }
  assert.deepEqual(results.map((r) => r[2]), [true, true, true, false]);
  assert.match(results[3][3], /^rate-limited:/);
});

test('an inline-media gift wrap of the size LocaPeer sends is accepted', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const client = await connect();
  t.after(() => client.ws.terminate());
  // A 150 KB image wraps to about 430 KB. The largest wrap the app sends
  // carries a seal padded to 320 KiB: about 437 KB once Base64-encoded.
  const dm = giftWrap(pubkeyOf(randomBytes(32)), { content: 'A'.repeat(448 * 1024) });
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
  const beat = giftWrap(pubkey);
  client.ws.send(JSON.stringify(['REQ', 'lp-history-1', catchUpFilter(pubkey, since)]));
  client.ws.send(JSON.stringify(['EVENT', beat]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'CLOSED' && m[1] === 'lp-history-1')));
  assert.match(client.messages.find((m) => m[0] === 'CLOSED')[2], /^auth-required:/);
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === beat.id)));
  const refused = client.messages.find((m) => m[0] === 'OK' && m[1] === beat.id);
  assert.equal(refused[2], false);
  // OutboxAckTracker must treat this as transient so the event stays queued.
  assert.match(refused[3], /^auth-required:/);

  assert.equal((await authenticate(client, priv))[2], true);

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

  const recipient = pubkeyOf(randomBytes(32));
  const queue = Array.from({ length: 120 }, (_, i) => giftWrap(recipient, { content: `wrap ${i}` }));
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
