'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { makeEvent, startRelay, connect, wait, waitFor } = require('./helpers');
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

