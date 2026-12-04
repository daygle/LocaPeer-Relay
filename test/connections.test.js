'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { randomBytes } = require('node:crypto');
const WebSocket = require('ws');

const {
  PORT,
  TMP_DIR,
  makeEvent,
  startRelay,
  connect,
  connectUntilWelcome,
  wait,
  waitFor,
  noticesOf,
  upgradeOutcome,
} = require('./helpers');
const { nextAdminPort, adminFetch, adminAuth, setupAdmin } = require('./admin-helpers');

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

test('a throttled LocaPeer REQ reconnects and replays the active subscriptions', async (t) => {
  const relay = await startRelay({ RATE_LIMIT_MESSAGES: '1', RATE_LIMIT_BURST: '2' });
  t.after(() => relay.kill());

  const recipient = 'b'.repeat(64);
  const since = Math.floor(Date.now() / 1000);
  const live = ['REQ', 'lp-hb', { kinds: [44, 1040, 1072], '#p': [recipient], since }];
  const catchup = ['REQ', 'lp-hb-catchup', { kinds: [1040, 1041], '#p': [recipient], since, limit: 1000 }];
  const publisher = await connect();
  t.after(() => publisher.ws.close());
  const heartbeat = makeEvent({ kind: 1040, tags: [['p', recipient]], createdAt: since });
  publisher.ws.send(JSON.stringify(['EVENT', heartbeat]));
  assert.ok(await waitFor(() => publisher.messages.some(([verb, id, accepted]) =>
    verb === 'OK' && id === heartbeat.id && accepted
  )));

  const client = await connect();
  t.after(() => client.ws.close());
  let closeCode;
  client.ws.once('close', (code) => { closeCode = code; });

  client.ws.send(JSON.stringify(live));
  client.ws.send(JSON.stringify(live));
  client.ws.send(JSON.stringify(catchup));
  assert.ok(await waitFor(() => closeCode !== undefined), 'the rejected REQ must trigger a reconnect');
  assert.equal(closeCode, 1013);

  const reconnected = await connect();
  t.after(() => reconnected.ws.close());
  for (const req of [live, catchup]) reconnected.ws.send(JSON.stringify(req));
  assert.ok(await waitFor(() => [live, catchup].every(([, id]) =>
    reconnected.messages.some(([verb, subId]) => verb === 'EOSE' && subId === id)
  )), 'both replayed subscriptions must receive EOSE');
  const catchupFrames = reconnected.messages.filter(([, subId]) => subId === catchup[1]);
  assert.deepEqual(catchupFrames, [['EVENT', catchup[1], heartbeat], ['EOSE', catchup[1]]]);
});

test('a throttled LocaPeer CLOSE still cancels a typing subscription', async (t) => {
  const relay = await startRelay({ RATE_LIMIT_MESSAGES: '1', RATE_LIMIT_BURST: '1' });
  t.after(() => relay.kill());

  const recipient = 'b'.repeat(64);
  const subId = `lp-dm-${recipient.slice(0, 16)}`;
  const filter = { kinds: [1053], '#p': [recipient], since: Math.floor(Date.now() / 1000) };
  const client = await connect();
  const observer = await connect();
  const publisher = await connect();
  for (const { ws } of [client, observer, publisher]) t.after(() => ws.close());

  observer.ws.send(JSON.stringify(['REQ', subId, filter]));
  assert.ok(await waitFor(() => observer.messages.some(([verb]) => verb === 'EOSE')));
  client.ws.send(JSON.stringify(['REQ', subId, filter]));
  client.ws.send(JSON.stringify(['CLOSE', subId]));
  assert.ok(await waitFor(() => noticesOf(client.messages).some((n) => n.includes('rate limit exceeded'))));

  const typing = makeEvent({ kind: 1053, tags: [['p', recipient]], content: 'typing' });
  publisher.ws.send(JSON.stringify(['EVENT', typing]));
  const receivedTyping = ([verb, id, event]) => verb === 'EVENT' && id === subId && event.id === typing.id;
  assert.ok(await waitFor(() => observer.messages.some(receivedTyping)), 'the control subscription must get the event');
  assert.equal(await waitFor(() => client.messages.some(receivedTyping), 200), false);
  assert.equal(client.ws.readyState, WebSocket.OPEN);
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

test('limits one author across connections, whatever address they use', async (t) => {
  const relay = await startRelay({ AUTHOR_EVENT_LIMIT: '3', AUTHOR_EVENT_WINDOW_SECONDS: '60' });
  t.after(() => relay.kill());

  const a = await connect();
  const b = await connect();
  const priv = randomBytes(32);
  const send = async (client, event) => {
    const from = client.messages.length;
    client.ws.send(JSON.stringify(['EVENT', event]));
    await waitFor(() => client.messages.slice(from).some((m) => m[0] === 'OK' && m[1] === event.id));
    return client.messages.slice(from).find((m) => m[0] === 'OK' && m[1] === event.id);
  };

  // Three events from one key are accepted, split over two connections.
  for (let i = 0; i < 3; i++) {
    const event = makeEvent({ priv, content: `quota ${i}` });
    const ack = await send(i % 2 ? b : a, event);
    assert.equal(ack[2], true, `event ${i} should be accepted`);
  }

  // The fourth is refused on the other connection, so a second address (or
  // connection) does not buy a second allowance.
  const limited = await send(b, makeEvent({ priv, content: 'quota 3' }));
  assert.equal(limited[2], false, 'the author quota must apply across connections');
  assert.match(limited[3], /rate-limited/);

  // The quota is per key: another author is unaffected.
  assert.equal((await send(a, makeEvent({ content: 'other author' })))[2], true);

  // Deletions are exempt, so an author over quota can still retract events.
  const deletion = makeEvent({ priv, kind: 5, content: '', tags: [['e', 'f'.repeat(64)]] });
  assert.equal((await send(a, deletion))[2], true, 'kind-5 deletions must not be quota-limited');

  a.ws.close();
  b.ws.close();
});

test('a replay of a stored event does not spend the author quota', async (t) => {
  const relay = await startRelay({ AUTHOR_EVENT_LIMIT: '2', AUTHOR_EVENT_WINDOW_SECONDS: '60' });
  t.after(() => relay.kill());

  const client = await connect();
  const priv = randomBytes(32);
  const send = async (event) => {
    const from = client.messages.length;
    client.ws.send(JSON.stringify(['EVENT', event]));
    await waitFor(() => client.messages.slice(from).some((m) => m[0] === 'OK' && m[1] === event.id));
    return client.messages.slice(from).find((m) => m[0] === 'OK' && m[1] === event.id);
  };

  // The first event spends one of the two units in the window.
  const first = makeEvent({ priv, content: 'quota replay 1' });
  assert.equal((await send(first))[2], true, 'the first event should be accepted');

  // A client that reconnects re-sends its whole outbox. The relay already holds
  // this event, so each replay must be acknowledged without spending quota.
  for (let i = 0; i < 5; i++) {
    const replay = await send(first);
    assert.equal(replay[2], true, 'a replay must be acknowledged');
    assert.match(replay[3], /duplicate/, 'a replay must be answered as a duplicate');
  }

  // The second unit is still available, and only now does the limit bite.
  assert.equal(
    (await send(makeEvent({ priv, content: 'quota replay 2' })))[2],
    true,
    'replays must not have spent the allowance'
  );
  const over = await send(makeEvent({ priv, content: 'quota replay 3' }));
  assert.equal(over[2], false, 'the third distinct event must exceed the quota');
  assert.match(over[3], /rate-limited/);

  client.ws.close();
});

