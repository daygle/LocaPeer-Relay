'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const net = require('net');
const WebSocket = require('ws');

const { PORT, makeEvent, startRelay, connect, wait, waitFor } = require('./helpers');
const { nextAdminPort, adminAuth, setupAdmin } = require('./admin-helpers');

test('a paused client cannot make the relay buffer a large REQ result set', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    RATE_LIMIT_MESSAGES: '100000',
    RATE_LIMIT_BURST: '100000',
  });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  async function heldBytes() {
    const res = await fetch(`http://127.0.0.1:${adminPort}/metrics`);
    const text = await res.text();
    const buffered = /^relay_ws_send_buffer_bytes (\d+)$/m.exec(text);
    const retained = /^relay_req_retained_bytes (\d+)$/m.exec(text);
    assert.ok(buffered && retained, 'expected the send-buffer and retained metrics on /metrics');
    return { buffered: parseInt(buffered[1], 10), retained: parseInt(retained[1], 10) };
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
  let held;
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline) {
    held = await heldBytes();
    peak = Math.max(peak, held.buffered);
    await wait(50);
  }
  const queued = events.reduce((n, e) => n + Buffer.byteLength(JSON.stringify(e)), 0);
  assert.ok(held.retained > 0, 'expected the paused client to leave its stream waiting');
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


test('stored events wait for the client to answer a ping, however many subscriptions it has', async (t) => {
  const relay = await startRelay({ RATE_LIMIT_MESSAGES: '100000', RATE_LIMIT_BURST: '100000' });
  t.after(() => relay.kill());

  // Events the size of a LocaPeer image message.
  const publisher = await connect();
  const body = 'x'.repeat(430 * 1024);
  const events = Array.from({ length: 6 }, (_, i) => makeEvent({ kind: 1040, content: `${i}:${body}` }));
  for (const e of events) publisher.ws.send(JSON.stringify(['EVENT', e]));
  assert.ok(
    await waitFor(() => publisher.messages.filter((m) => m[0] === 'OK' && m[2] === true).length === events.length, 20000),
    'expected every event to be stored'
  );
  publisher.ws.close();

  // This client reads everything but answers pings only when told to, as if
  // they were still queued behind data on a slow link.
  const messages = [];
  const pings = [];
  const ws = new WebSocket(`ws://127.0.0.1:${PORT}`, { autoPong: false });
  ws.on('message', (buf) => messages.push(JSON.parse(buf.toString())));
  ws.on('ping', (data) => pings.push(data));
  await new Promise((resolve, reject) => ws.on('open', resolve).on('error', reject));
  const received = () => messages.filter((m) => m[0] === 'EVENT').length;

  const subs = Array.from({ length: 8 }, (_, i) => `turn-${i}`);
  for (const id of subs) ws.send(JSON.stringify(['REQ', id, { kinds: [1040], limit: 1000 }]));

  // One event is already past the limit, so the relay must stop there: every
  // unread byte delays the keepalive's ping, and too many get the client dropped.
  assert.ok(await waitFor(() => received() > 0 && pings.length > 0), 'expected an event and then a ping');
  await wait(500);
  assert.equal(received(), 1, 'expected the relay to wait for the pong before sending more');

  // Answering lets exactly the next one through.
  ws.pong(pings.at(-1));
  assert.ok(await waitFor(() => received() === 2), 'expected the pong to release the next event');
  await wait(200);
  assert.equal(received(), 2);

  // A subscription closed while it waits must pass its turn on, and a pong that
  // lost its number must not stall the stream.
  ws.send(JSON.stringify(['CLOSE', subs[3]]));
  await wait(200);
  ws.on('ping', () => ws.pong());
  ws.pong();
  const open = subs.filter((id) => id !== subs[3]);
  assert.ok(
    await waitFor(() => open.every((id) => messages.some((m) => m[0] === 'EOSE' && m[1] === id)), 20000),
    'expected every open subscription to finish'
  );
  const expected = events.map((e) => e.id).sort();
  for (const id of open) {
    const got = messages.filter((m) => m[0] === 'EVENT' && m[1] === id).map((m) => m[2].id).sort();
    assert.deepEqual(got, expected, `expected ${id} to receive every event once`);
  }
  ws.close();
});

test('replacing a subscription that waits for a pong releases the events it held', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    RATE_LIMIT_MESSAGES: '100000',
    RATE_LIMIT_BURST: '100000',
  });
  t.after(() => relay.kill());

  const publisher = await connect();
  const body = 'x'.repeat(430 * 1024);
  const events = Array.from({ length: 6 }, (_, i) => makeEvent({ kind: 1040, content: `${i}:${body}` }));
  for (const e of events) publisher.ws.send(JSON.stringify(['EVENT', e]));
  assert.ok(
    await waitFor(() => publisher.messages.filter((m) => m[0] === 'OK' && m[2] === true).length === events.length, 20000),
    'expected every event to be stored'
  );
  publisher.ws.close();

  const ws = new WebSocket(`ws://127.0.0.1:${PORT}`, { autoPong: false });
  const messages = [];
  let lastPing;
  ws.on('message', (buf) => messages.push(JSON.parse(buf.toString())));
  ws.on('ping', (data) => (lastPing = data));
  await new Promise((resolve, reject) => ws.on('open', resolve).on('error', reject));
  const req = (id) => ws.send(JSON.stringify(['REQ', id, { kinds: [1040], limit: 1000 }]));
  const retainedBytes = async () => {
    const text = await (await fetch(`http://127.0.0.1:${adminPort}/metrics`)).text();
    return parseInt(/^relay_req_retained_bytes (\d+)$/m.exec(text)[1], 10);
  };

  // The first event uses up what may be sent without a pong; everything after it
  // waits. Each REQ below fetches a page, and the one it replaces must drop its own.
  req('same');
  assert.ok(await waitFor(() => lastPing !== undefined), 'expected a ping after the first event');
  for (let i = 0; i < 60; i++) req('same');
  req('closed');
  ws.send(JSON.stringify(['CLOSE', 'closed']));
  await wait(1000);
  const retained = await retainedBytes();
  // One live stream may hold a page of up to 2 MB; 60 abandoned ones held 25 MB.
  assert.ok(retained > 0, 'expected the live subscription to hold its page');
  assert.ok(retained < 4 * 1024 * 1024, `expected only the live subscription's page, saw ${retained} bytes`);

  // The live subscription still gets everything once the client answers.
  const from = messages.length;
  ws.on('ping', (data) => ws.pong(data));
  ws.pong(lastPing);
  assert.ok(await waitFor(() => messages.some((m) => m[0] === 'EOSE' && m[1] === 'same'), 10000), 'expected the last REQ to finish');
  const got = messages.slice(from).filter((m) => m[0] === 'EVENT' && m[1] === 'same').map((m) => m[2].id);
  assert.deepEqual(got.sort(), events.map((e) => e.id).sort());
  assert.equal(await retainedBytes(), 0, 'expected nothing left once every stream ended');
  ws.close();
});

test('the keepalive gives a client time to read what was sent before the ping', async (t) => {
  const relay = await startRelay({ WS_PING_INTERVAL_MS: '1000' });
  t.after(() => relay.kill());

  const publisher = await connect();
  const event = makeEvent({ kind: 1040, content: 'x'.repeat(430 * 1024) });
  publisher.ws.send(JSON.stringify(['EVENT', event]));
  assert.ok(await waitFor(() => publisher.messages.some((m) => m[0] === 'OK' && m[2] === true)), 'expected the event to be stored');

  // Neither client answers pings. To the relay, one of them may still be busy
  // reading a large event; the other has nothing to read.
  const silentClient = async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}`, { autoPong: false });
    const client = { ws, events: 0, closed: false, lastPing: undefined };
    ws.on('message', (buf) => (client.events += buf.toString().startsWith('["EVENT"') ? 1 : 0));
    ws.on('ping', (data) => (client.lastPing = data));
    ws.on('close', () => (client.closed = true));
    await new Promise((resolve, reject) => ws.on('open', resolve).on('error', reject));
    return client;
  };
  const reading = await silentClient();
  reading.ws.send(JSON.stringify(['REQ', 'big', { kinds: [1040] }]));
  assert.ok(await waitFor(() => reading.events === 1), 'expected the large event');
  const idle = await silentClient();

  assert.ok(await waitFor(() => idle.closed, 5000), 'expected a silent client with nothing to read to be dropped');
  await wait(2500); // several more ping rounds
  assert.equal(reading.closed, false, 'a client with a large event to read must get more time');

  // Once it has answered, it has nothing left to read, so silence counts again.
  reading.ws.pong(reading.lastPing);
  assert.ok(await waitFor(() => reading.closed, 5000), 'expected the client to be dropped once it had caught up');
  publisher.ws.close();
});

test('the keepalive lets a client finish a slow upload', async (t) => {
  const relay = await startRelay({ WS_PING_INTERVAL_MS: '1000' });
  t.after(() => relay.kill());

  // A raw socket, to send one message a little at a time. Like a real client,
  // it cannot answer a ping in the middle of it.
  const slowClient = async (message) => {
    const socket = net.connect(PORT, '127.0.0.1');
    const client = { socket, received: '', closed: false };
    socket.on('data', (buf) => (client.received += buf.toString('latin1')));
    socket.on('error', () => {});
    socket.on('close', () => (client.closed = true));
    socket.write('GET / HTTP/1.1\r\nHost: relay\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
      `Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\n\r\n`);
    assert.ok(await waitFor(() => client.received.includes('101 Switching Protocols')), 'expected the upgrade');
    const header = Buffer.alloc(14); // one text frame, masked with zeros
    header[0] = 0x81;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(message.length), 2);
    socket.write(header);
    return client;
  };
  const upload = Buffer.from(JSON.stringify(['EVENT', makeEvent({ kind: 1040, content: 'x'.repeat(100 * 1024) })]));
  const uploading = await slowClient(upload);
  const stalled = await slowClient(upload);
  stalled.socket.write(upload.subarray(0, 50 * 1024));

  const chunk = Math.ceil(upload.length / 25);
  for (let i = 0; i < upload.length && !uploading.closed; i += chunk) {
    uploading.socket.write(upload.subarray(i, i + chunk));
    await wait(200); // about five ping rounds in all
  }
  assert.ok(await waitFor(() => /"OK","[0-9a-f]+",true/.test(uploading.received)), 'expected the slow upload to be accepted');
  assert.equal(stalled.closed, true, 'a client that stopped halfway must be dropped');

  // Having sent everything, it no longer has a reason not to answer.
  assert.ok(await waitFor(() => uploading.closed, 5000), 'expected the client to be dropped once it was done');
});
