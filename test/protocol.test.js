'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { randomBytes } = require('node:crypto');
const Database = require('better-sqlite3');
const { schnorr } = require('@noble/curves/secp256k1.js');
const { hexToBytes } = require('@noble/curves/utils.js');

const { PORT, TMP_DIR, makeEvent, startRelay, connect, wait, waitFor, noticesOf } = require('./helpers');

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

test('live-only and overlapping subscriptions each get their matching event', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const client = await connect();
  t.after(() => client.ws.close());

  const stored = makeEvent({ content: 'stored' });
  client.ws.send(JSON.stringify(['EVENT', stored]));
  assert.ok(await waitFor(() => client.messages.some(([verb, id, ok]) => verb === 'OK' && id === stored.id && ok)));

  const filters = [['live1', { kinds: [1], limit: 0 }], ['live2', { limit: 0 }],
    ['empty-ids', { ids: [] }], ['empty-kinds', { kinds: [] }], ['empty-authors', { authors: [] }]];
  for (const [id, filter] of filters) client.ws.send(JSON.stringify(['REQ', id, filter]));
  assert.ok(await waitFor(() => client.messages.filter(([verb]) => verb === 'EOSE').length === filters.length));
  assert.equal(client.messages.some(([verb]) => verb === 'EVENT'), false);

  const live = makeEvent({ content: 'live' });
  client.ws.send(JSON.stringify(['EVENT', live]));
  assert.ok(await waitFor(() => client.messages.filter(([verb]) => verb === 'EVENT').length >= 2));
  assert.deepEqual(client.messages.filter(([verb]) => verb === 'EVENT'), [
    ['EVENT', 'live1', live], ['EVENT', 'live2', live],
  ]);
});

test('overlapping filters keep their own limits and repeated tags occupy one slot', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const client = await connect();
  t.after(() => client.ws.close());

  const now = Math.floor(Date.now() / 1000);
  const tags = [['p', 'recipient'], ['p', 'recipient'], ['t', 'chat'], ['t', 'chat']];
  const events = [makeEvent({ tags, createdAt: now }), makeEvent({ tags, createdAt: now - 1 })];
  for (const event of events) client.ws.send(JSON.stringify(['EVENT', event]));
  assert.ok(await waitFor(() => client.messages.filter(([verb, , ok]) => verb === 'OK' && ok).length === 2));

  const filter = { '#p': ['recipient'], '#t': ['chat'], limit: 1 };
  client.ws.send(JSON.stringify(['REQ', 'union', { kinds: [1], limit: 1 }, filter]));
  client.ws.send(JSON.stringify(['REQ', 'tags', { ...filter, limit: 2 }]));
  assert.ok(await waitFor(() => client.messages.filter(([verb]) => verb === 'EOSE').length === 2));
  assert.deepEqual(client.messages.filter(([verb, id]) => verb === 'EVENT' && id === 'union'), [['EVENT', 'union', events[0]]]);
  assert.deepEqual(client.messages.filter(([verb, id]) => verb === 'EVENT' && id === 'tags'), events.map((event) => ['EVENT', 'tags', event]));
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

test('NIP-09: an a tag retracts the author\'s replaceable and addressable events', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const author = randomBytes(32);
  const other = randomBytes(32);

  // An event id repeats when the same event is sent again, so a response is
  // matched by count: waiting for "an OK for this id" would accept the first.
  const okCount = (id) => client.messages.filter((m) => m[0] === 'OK' && m[1] === id).length;
  const send = async (e) => {
    const before = okCount(e.id);
    client.ws.send(JSON.stringify(['EVENT', e]));
    await waitFor(() => okCount(e.id) > before, 5000);
    return client.messages.filter((m) => m[0] === 'OK' && m[1] === e.id).pop();
  };
  const query = async (sub, filter) => {
    client.ws.send(JSON.stringify(['REQ', sub, filter]));
    await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === sub), 5000);
    return client.messages.filter((m) => m[0] === 'EVENT' && m[1] === sub).map((m) => m[2].id);
  };

  const article = makeEvent({ kind: 30023, content: 'long form', tags: [['d', 'post-1']], priv: author });
  assert.equal((await send(article))[2], true);
  const authorPub = article.pubkey;

  // A coordinate naming someone else's pubkey cannot retract their address, and
  // an "a" tag on a kind that has no address is not a way to wipe that kind.
  const theirs = makeEvent({ kind: 30023, content: 'not yours', tags: [['d', 'theirs']], priv: other });
  assert.equal((await send(theirs))[2], true);
  const note = makeEvent({ kind: 1, content: 'keep me', priv: author });
  assert.equal((await send(note))[2], true);
  const hostile = makeEvent({
    kind: 5, content: '', priv: author,
    tags: [['a', `30023:${theirs.pubkey}:theirs`], ['a', `1:${authorPub}:`], ['k', '30023'], ['k', '1']],
  });
  assert.equal((await send(hostile))[2], true);
  assert.ok((await query('theirs', { kinds: [30023], authors: [theirs.pubkey] })).includes(theirs.id),
    'another author\'s address must survive');
  assert.ok((await query('note', { kinds: [1], authors: [authorPub] })).includes(note.id),
    'a kind without an address must not be wiped by an a tag');

  // The author retracts their own address, naming the coordinate and its kind.
  const deletion = makeEvent({
    kind: 5, content: 'retracted', priv: author,
    tags: [['a', `30023:${authorPub}:post-1`], ['k', '30023']],
  });
  assert.equal((await send(deletion))[2], true);
  assert.ok(!(await query('after', { kinds: [30023], authors: [authorPub] })).includes(article.id),
    'the addressable event must be deleted');
  assert.ok((await query('del', { ids: [deletion.id] })).includes(deletion.id),
    'the deletion request is kept for offline peers');

  // Re-publishing the retracted version is refused.
  const replay = await send(article);
  assert.equal(replay[2], false);
  assert.match(replay[3], /^blocked:/);

  // A deletion that arrives before the event still blocks it later.
  const early = makeEvent({
    kind: 5, content: '', priv: author,
    tags: [['a', `30023:${authorPub}:post-2`], ['k', '30023']],
  });
  assert.equal((await send(early))[2], true);
  const late = makeEvent({
    kind: 30023, content: 'published later', tags: [['d', 'post-2']], priv: author,
    createdAt: early.created_at,
  });
  const lateOk = await send(late);
  assert.equal(lateOk[2], false, 'an event at a deleted address must be refused');
  assert.match(lateOk[3], /^blocked:/);

  // NIP-09 covers versions up to the deletion request's created_at only, so a
  // newer version of the same address can be published afterwards.
  const updated = makeEvent({
    kind: 30023, content: 'rewritten', tags: [['d', 'post-1']], priv: author,
    createdAt: deletion.created_at + 1,
  });
  assert.equal((await send(updated))[2], true, 'a newer version of the address must be accepted');
  assert.ok((await query('new', { kinds: [30023], authors: [authorPub] })).includes(updated.id));

  // A plain replaceable event (kind 0) is addressed with an empty identifier.
  const meta = makeEvent({ kind: 0, content: '{"name":"a"}', priv: author });
  assert.equal((await send(meta))[2], true);
  const metaDeletion = makeEvent({
    kind: 5, content: '', priv: author,
    tags: [['a', `0:${authorPub}:`], ['k', '0']],
  });
  assert.equal((await send(metaDeletion))[2], true);
  assert.ok(!(await query('meta', { kinds: [0], authors: [authorPub] })).includes(meta.id),
    'a kind-0 event must be retractable by its address');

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

test('LocaPeer pages through more than 1000 stored events, including timestamp ties', async (t) => {
  const relay = await startRelay({
    RATE_LIMIT_MESSAGES: '100000', RATE_LIMIT_BURST: '100000', AUTHOR_EVENT_LIMIT: '2000',
  });
  t.after(() => relay.kill());
  const publisher = await connect();
  const reader = await connect();
  t.after(() => { publisher.ws.close(); reader.ws.close(); });

  const recipient = 'a'.repeat(64);
  const key = randomBytes(32);
  const time = Math.floor(Date.now() / 1000);
  const events = Array.from({ length: 1025 }, (_, i) => makeEvent({
    kind: 1040, content: String(i), priv: key,
    createdAt: i === 0 ? time - 1 : time, tags: [['p', recipient]],
  }));
  const otherRecipient = makeEvent({
    kind: 1040, priv: key, createdAt: time, tags: [['p', 'b'.repeat(64)]],
  });
  for (const event of [...events, otherRecipient]) publisher.ws.send(JSON.stringify(['EVENT', event]));
  assert.ok(await waitFor(() => publisher.messages.filter(([verb]) => verb === 'OK').length === events.length + 1, 20000));
  assert.ok(publisher.messages.filter(([verb]) => verb === 'OK').every(([, , ok]) => ok));

  const filter = { kinds: [1040], '#p': [recipient], since: time - 1, limit: 1000 };
  const legacy = 'legacy';
  reader.ws.send(JSON.stringify(['REQ', legacy, filter]));
  assert.ok(await waitFor(() => reader.messages.some(([verb, id]) => verb === 'EOSE' && id === legacy), 10000));
  assert.equal(reader.messages.filter(([verb, id]) => verb === 'EVENT' && id === legacy).length, 1000);
  assert.deepEqual(reader.messages.find(([verb, id]) => verb === 'EOSE' && id === legacy), ['EOSE', legacy]);
  reader.ws.send(JSON.stringify(['CLOSE', legacy]));

  const received = [];
  let before;
  let complete = false;
  for (let page = 0; page < 100; page++) {
    const subId = `history-${page}`;
    reader.ws.send(JSON.stringify(['REQ', subId, { ...filter, locapeer_page: { before } }]));
    assert.ok(await waitFor(() => reader.messages.some(([verb, id]) => verb === 'EOSE' && id === subId)));
    const pageEvents = reader.messages.filter(([verb, id]) => verb === 'EVENT' && id === subId);
    assert.ok(pageEvents.length <= 24, 'one REQ must remain bounded');
    received.push(...pageEvents.map(([, , event]) => event.id));
    const [, , continuation] = reader.messages.find(([verb, id]) => verb === 'EOSE' && id === subId);
    reader.ws.send(JSON.stringify(['CLOSE', subId]));
    before = continuation.before;
    if (!before) {
      assert.equal(pageEvents.length, 0);
      complete = true;
      break;
    }
    const [, , last] = pageEvents.at(-1);
    assert.deepEqual(before, { created_at: last.created_at, id: last.id });
  }
  assert.equal(complete, true);
  const expected = events.slice(1).map((event) => event.id).sort().reverse();
  expected.push(events[0].id);
  assert.deepEqual(received, expected);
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

test('NIP-01: ephemeral events are broadcast but never stored', async (t) => {
  const relay = await startRelay({}, { keepDbFiles: true });
  t.after(() => relay.kill());

  const publisher = await connect();
  const subscriber = await connect();
  subscriber.ws.send(JSON.stringify(['REQ', 'eph', { kinds: [20001] }]));
  await waitFor(() => subscriber.messages.some((m) => m[0] === 'EOSE' && m[1] === 'eph'));

  const event = makeEvent({ kind: 20001, content: 'ephemeral ping' });
  publisher.ws.send(JSON.stringify(['EVENT', event]));
  assert.equal(
    await waitFor(() => publisher.messages.some((m) => m[0] === 'OK' && m[1] === event.id)),
    true,
    'expected an OK for an ephemeral event'
  );
  const ack = publisher.messages.find((m) => m[0] === 'OK' && m[1] === event.id);
  assert.equal(ack[2], true, 'an ephemeral event is accepted, just not stored');

  // A live subscription receives it...
  assert.equal(
    await waitFor(() =>
      subscriber.messages.some((m) => m[0] === 'EVENT' && m[1] === 'eph' && m[2].id === event.id)
    ),
    true,
    'expected the ephemeral event to reach live subscribers'
  );

  // ...but a REQ issued afterwards must not return it.
  const late = await connect();
  late.ws.send(JSON.stringify(['REQ', 'late', { ids: [event.id] }]));
  assert.equal(
    await waitFor(() => late.messages.some((m) => m[0] === 'EOSE' && m[1] === 'late')),
    true,
    'expected EOSE'
  );
  assert.equal(
    late.messages.some((m) => m[0] === 'EVENT' && m[1] === 'late'),
    false,
    'a REQ must not return an ephemeral event'
  );

  publisher.ws.close();
  subscriber.ws.close();
  late.ws.close();
  await relay.kill();

  const db = new Database(relay.dbPath, { readonly: true });
  const events = db.prepare('SELECT COUNT(*) AS n FROM events WHERE id = ?').get(event.id).n;
  const tags = db.prepare('SELECT COUNT(*) AS n FROM tags WHERE event_id = ?').get(event.id).n;
  const sizes = db.prepare('SELECT COUNT(*) AS n FROM event_sizes WHERE event_id = ?').get(event.id).n;
  db.close();
  for (const file of [relay.dbPath, relay.dbPath + '-wal', relay.dbPath + '-shm']) {
    fs.rmSync(file, { force: true });
  }

  assert.equal(events, 0, 'the ephemeral event must not be stored');
  assert.equal(tags, 0, 'no tags may be stored for it');
  assert.equal(sizes, 0, 'no size row may be stored for it');
});

