'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { randomBytes, scryptSync } = require('node:crypto');
const http = require('node:http');
const Database = require('better-sqlite3');

// A request on its own socket, with no client-side queue: needed to put more
// requests in flight than a fetch pool would.
function rawGet(port, pathname, authorization) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: pathname,
        method: 'GET',
        agent: false,
        headers: { ...(authorization ? { Authorization: authorization } : {}), Connection: 'close' },
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode }));
      }
    );
    req.on('error', reject);
    req.end();
  });
}

const { TMP_DIR, makeEvent, startRelay, connect, wait, waitFor, noticesOf } = require('./helpers');
const {
  nextAdminPort,
  adminFetch,
  ADMIN_USER,
  ADMIN_PASS,
  adminAuth,
  setupAdmin,
} = require('./admin-helpers');

// ---------------------------------------------------------------------------
// Admin panel API
// ---------------------------------------------------------------------------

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

test('admin login supports UTF-8 credentials and the panel handles its own rejection', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  const username = 'Rélay Admin';
  const password = 'test:pässword 🔑';
  const invalid = await adminFetch(adminPort, '/api/setup', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'unusable:name', password }),
  });
  assert.equal(invalid.res.status, 400);
  assert.deepEqual(invalid.body.errors, [{ field: 'username', message: 'Username cannot contain a colon' }]);
  const setup = await adminFetch(adminPort, '/api/setup', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  assert.equal(setup.res.status, 200);

  const panel = { 'X-LocaPeer-Panel': '1' };
  // Opening a protected URL without credentials should not lock out a login.
  for (let i = 0; i < 12; i++) {
    const denied = await adminFetch(adminPort, '/api/stats', { headers: panel });
    assert.equal(denied.res.status, 401);
    assert.equal(denied.res.headers.get('WWW-Authenticate'), null);
    assert.equal(denied.body.error, 'Invalid username or password');
  }
  const ordinary = await adminFetch(adminPort, '/api/stats');
  assert.match(ordinary.res.headers.get('WWW-Authenticate'), /^Basic .*charset="UTF-8"/);
  const authorization = 'basic ' + Buffer.from(`${username}:${password}`, 'utf8').toString('base64');
  const loggedIn = await adminFetch(adminPort, '/api/stats', { headers: { ...panel, Authorization: authorization } });
  assert.equal(loggedIn.res.status, 200);
  const wrongAuthorization = 'Basic ' + Buffer.from(`${username}:best:pässword 🔑`, 'utf8').toString('base64');
  const wrongPassword = await adminFetch(adminPort, '/api/stats', { headers: { ...panel, Authorization: wrongAuthorization } });
  assert.equal(wrongPassword.res.status, 401, 'a same-length password must not match the warm cache');
  const rotation = await adminFetch(adminPort, '/api/credentials', {
    method: 'POST', headers: { ...panel, Authorization: authorization, 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'unusable:name', password }),
  });
  assert.equal(rotation.res.status, 400);
  assert.equal((await adminFetch(adminPort, '/api/stats', { headers: { Authorization: authorization } })).res.status, 200);
});

test('admin API: rotating the credentials revokes the old password immediately', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `rotate-${process.pid}-${Date.now()}.db`);

  // Two processes sharing the database: relay B performs the rotation while
  // relay A has already verified (and cached) the old credentials.
  const adminA = nextAdminPort();
  const relayA = await startRelay({ ADMIN_PORT: String(adminA) }, { dbPath, port: 7917 });
  const adminB = nextAdminPort();
  const relayB = await startRelay({ ADMIN_PORT: String(adminB) }, { dbPath, port: 7918 });
  t.after(async () => {
    await relayB.kill();
    await relayA.kill();
  });
  await setupAdmin(adminA);

  const oldAuth = adminAuth();
  const newAuth = 'Basic ' + Buffer.from('operator:new-passw0rd').toString('base64');
  const post = (port, headers, body) => adminFetch(port, '/api/credentials', {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const status = async (port, auth) => (await adminFetch(port, '/api/stats', { headers: { Authorization: auth } })).res.status;

  // Rotation requires the current credentials.
  const anon = await post(adminB, {}, { username: 'operator', password: 'new-passw0rd' });
  assert.equal(anon.res.status, 401, 'expected 401 without credentials');

  // The credentials are still validated like the first-run setup.
  const weak = await post(adminB, { Authorization: oldAuth }, { username: 'op', password: 'short' });
  assert.equal(weak.res.status, 400);
  assert.ok(weak.body.errors.length > 0, 'expected validation errors');

  // Prime both processes' verification caches with the current password.
  assert.equal(await status(adminA, oldAuth), 200);
  assert.equal(await status(adminB, oldAuth), 200);

  const rotated = await post(adminB, { Authorization: oldAuth }, { username: 'operator', password: 'new-passw0rd' });
  assert.equal(rotated.res.status, 200);
  assert.equal(rotated.body.ok, true);

  // A cached success must not keep the old password alive - in this process or
  // in the other relay process that shares the database.
  assert.equal(await status(adminB, oldAuth), 401, 'the old password must stop working at once');
  assert.equal(await status(adminA, oldAuth), 401, 'the old password must be revoked fleet-wide');
  assert.equal(await status(adminA, newAuth), 200, 'the new credentials must be accepted');
  assert.equal(await status(adminB, newAuth), 200, 'the new credentials must be accepted');

  // The rotation is audited, and the password never reaches the audit log.
  const audit = await adminFetch(adminA, '/api/audit', { headers: { Authorization: newAuth } });
  const entry = audit.body.entries.find((e) => e.action === 'admin_credentials_change');
  assert.ok(entry, 'expected an audit entry for the rotation');
  assert.equal(entry.detail, 'operator');
  assert.equal(JSON.stringify(audit.body.entries).includes('new-passw0rd'), false, 'the password must never be logged');
});

test('admin API: rotating the credentials closes open stats streams', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  const oldAuth = adminAuth();

  // A stream is authorised once, when it opens, so it must be closed explicitly
  // when that credential stops being valid.
  const openStream = async (auth) => {
    const res = await fetch(`http://127.0.0.1:${adminPort}/api/stats/stream`, { headers: { Authorization: auth } });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    assert.ok(first.value && !first.done, 'expected an initial stats frame');
    return reader;
  };

  const reader = await openStream(oldAuth);

  const rotated = await adminFetch(adminPort, '/api/credentials', {
    method: 'POST',
    headers: { Authorization: oldAuth, 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'operator', password: 'new-passw0rd' }),
  });
  assert.equal(rotated.res.status, 200);

  // The already-open stream must end rather than keep delivering stats.
  const ended = await Promise.race([
    reader.read().then((r) => r.done).catch(() => true),
    new Promise((r) => setTimeout(() => r('timeout'), 4000)),
  ]);
  assert.equal(ended, true, 'the rotation must close a stream opened with the old password');

  // The old password cannot open a new one, and the new pair can.
  const refused = await fetch(`http://127.0.0.1:${adminPort}/api/stats/stream`, { headers: { Authorization: oldAuth } });
  assert.equal(refused.status, 401);
  await refused.body?.cancel();

  const newAuth = 'Basic ' + Buffer.from('operator:new-passw0rd').toString('base64');
  const fresh = await openStream(newAuth);
  await fresh.cancel().catch(() => {});
});

test('admin API: rotating the credentials in one relay process closes the streams of another', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `rotate-stream-${process.pid}-${Date.now()}.db`);
  const adminA = nextAdminPort();
  const adminB = nextAdminPort();
  const relayA = await startRelay({ ADMIN_PORT: String(adminA) }, { dbPath, port: 7919 });
  t.after(() => relayA.kill());
  const relayB = await startRelay({ ADMIN_PORT: String(adminB) }, { dbPath, port: 7920 });
  t.after(() => relayB.kill());
  await setupAdmin(adminA);

  // Collects what relay B streams until the stream ends.
  const openStream = async (auth) => {
    const res = await fetch(`http://127.0.0.1:${adminB}/api/stats/stream`, { headers: { Authorization: auth } });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const stream = { frames: 0, ended: false, cancel: () => reader.cancel().catch(() => {}) };
    (async () => {
      try {
        while (!(await reader.read()).done) stream.frames += 1;
      } catch {
        // An aborted stream has ended too.
      }
      stream.ended = true;
    })();
    assert.ok(await waitFor(() => stream.frames > 0), 'expected an initial stats frame');
    return stream;
  };
  // A new connection makes relay B push a frame, which is when it checks.
  const pushFrame = async () => (await connect(7920)).ws.close();

  const before = await openStream(adminAuth());
  const seen = before.frames;
  await pushFrame();
  assert.ok(await waitFor(() => before.frames > seen), 'expected the stream to deliver while its credentials are current');
  assert.equal(before.ended, false);

  const rotated = await adminFetch(adminA, '/api/credentials', {
    method: 'POST',
    headers: { Authorization: adminAuth(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'operator', password: 'new-passw0rd' }),
  });
  assert.equal(rotated.res.status, 200);
  await pushFrame();
  assert.ok(await waitFor(() => before.ended, 5000), 'relay B must close a stream opened with the old password');

  // A stream opened with the new pair stays open.
  const after = await openStream('Basic ' + Buffer.from('operator:new-passw0rd').toString('base64'));
  const seenAfter = after.frames;
  await pushFrame();
  assert.ok(await waitFor(() => after.frames > seenAfter), 'expected the new stream to keep delivering');
  assert.equal(after.ended, false);
  await after.cancel();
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

test('admin API: the event count tracks writes from another process and deletions', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `count-${process.pid}-${Date.now()}.db`);

  // Two relay processes sharing one database: the count is cached in relay A but
  // must still follow writes committed by relay B.
  const adminA = nextAdminPort();
  const relayA = await startRelay({ ADMIN_PORT: String(adminA) }, { dbPath, port: 7915 });
  t.after(() => relayA.kill());
  const relayB = await startRelay({ ADMIN_PORT: String(nextAdminPort()) }, { dbPath, port: 7916 });
  t.after(() => relayB.kill());
  await setupAdmin(adminA);
  const headers = { Authorization: adminAuth() };

  const countAtA = async () => (await adminFetch(adminA, '/api/stats', { headers })).body.events;
  const waitForCount = async (expected) => {
    const deadline = Date.now() + 5000;
    let seen = await countAtA();
    while (seen !== expected && Date.now() < deadline) {
      await wait(100);
      seen = await countAtA();
    }
    return seen;
  };

  // Read it once so relay A has a cached value (zero) to serve from.
  assert.equal(await countAtA(), 0, 'expected an empty database');

  const clientB = await connect(7916);
  const sendFromB = async (event) => {
    const from = clientB.messages.length;
    clientB.ws.send(JSON.stringify(['EVENT', event]));
    const acked = await waitFor(
      () => clientB.messages.slice(from).some((m) => m[0] === 'OK' && m[1] === event.id && m[2] === true),
      5000
    );
    assert.equal(acked, true, 'relay B should store the event');
  };

  const priv = randomBytes(32);
  const one = makeEvent({ priv, content: 'count one' });
  const two = makeEvent({ priv, content: 'count two' });
  await sendFromB(one);
  await sendFromB(two);
  assert.equal(await waitForCount(2), 2, 'relay A must report events stored by relay B');

  // A kind-5 deletion removes its two targets but stores the deletion itself.
  await sendFromB(makeEvent({ priv, kind: 5, content: '', tags: [['e', one.id], ['e', two.id]] }));
  assert.equal(await waitForCount(1), 1, 'the count must follow a deletion');

  clientB.ws.close();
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

test('admin API: a refused settings change is not recorded as a change', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  const refused = await adminFetch(adminPort, '/api/settings', {
    method: 'PUT',
    headers: { Authorization: adminAuth(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ values: { MAX_CONNECTIONS: '0' } }),
  });
  assert.equal(refused.res.status, 400);

  const audit = await adminFetch(adminPort, '/api/audit', { headers: { Authorization: adminAuth() } });
  assert.equal(audit.body.entries.some((e) => e.action === 'settings_change'), false);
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

test('admin API: a burst of logins hashes off the event loop and still trips the lockout', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  // Twenty bad logins at once: each one costs a real scrypt hash, so with a
  // synchronous hash the relay's event loop would be stuck for seconds.
  const wrong = { Authorization: 'Basic ' + Buffer.from('admin:wrongpass').toString('base64') };
  const burst = Promise.all(
    Array.from({ length: 20 }, () =>
      fetch(`http://127.0.0.1:${adminPort}/api/settings`, { headers: wrong }).then((r) => r.status)
    )
  );

  // The unauthenticated health endpoint must answer while that burst is still
  // hashing: the work belongs on the threadpool, not the main thread.
  await wait(50);
  const started = Date.now();
  const health = await adminFetch(adminPort, '/api/health');
  const elapsed = Date.now() - started;
  assert.equal(health.res.status, 200, 'health should answer during the burst');
  assert.ok(elapsed < 1500, `health took ${elapsed} ms while logins were hashing`);

  // Every attempt is refused, one way or another: 401 for wrong credentials,
  // 503 for a derivation the queue shed (overload, which must not count as a
  // failure), and 429 for requests that arrive once the failures above have
  // already tripped the lockout.
  const statuses = await burst;
  assert.ok(
    statuses.every((s) => s === 401 || s === 429 || s === 503),
    `unexpected statuses: ${statuses.join(',')}`
  );
  assert.ok(statuses.includes(401), 'expected bad credentials to be rejected');

  // The burst still counts against the address: it is locked out afterwards,
  // credentials or not.
  const locked = await fetch(`http://127.0.0.1:${adminPort}/api/settings`, {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(locked.status, 429, 'expected the burst to trip the lockout');
  assert.equal(relay.alive(), true);
});

test('admin API: a shed login is not counted against the lockout', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  // Twenty correct logins at once, like the panel opening after the 60 s cache
  // expired. Only one derivation fits at a time, so the rest are shed with a
  // 503 - an overload answer that says nothing about the password.
  const results = await Promise.all(
    Array.from({ length: 20 }, () => rawGet(adminPort, '/api/settings', adminAuth()))
  );
  const statuses = results.map((r) => r.status);
  assert.ok(
    statuses.includes(503),
    `expected the queue to shed some requests, got ${statuses.join(',')}`
  );
  assert.ok(statuses.includes(200), 'expected the credentials to be accepted');

  // If those 503s counted as failures the address would be locked out for 15
  // minutes, and the administrator behind the burst would be shut out.
  const after = await adminFetch(adminPort, '/api/settings', { headers: { Authorization: adminAuth() } });
  assert.equal(after.res.status, 200, 'a burst of correct credentials must not trip the lockout');
});

test('admin API: concurrent setup requests spend one hash and refuse the rest', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());

  // Setup is unauthenticated and hashes before it writes, so without a guard
  // every one of these would queue a derivation and the burst would fill the
  // hash queue (seen before the fix: eighteen "relay is busy" 400s).
  const started = Date.now();
  const results = await Promise.all(
    Array.from({ length: 20 }, () =>
      fetch(`http://127.0.0.1:${adminPort}/api/setup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: ADMIN_USER, password: ADMIN_PASS }),
      }).then(async (res) => ({ status: res.status, body: await res.json().catch(() => ({})) }))
    )
  );
  const elapsed = Date.now() - started;

  assert.equal(
    results.filter((r) => r.status === 200).length,
    1,
    'exactly one setup may win'
  );
  for (const result of results.filter((r) => r.status !== 200)) {
    assert.equal(result.status, 409, `unexpected status ${result.status}: ${JSON.stringify(result.body)}`);
  }
  assert.equal(
    results.some((r) => r.status === 400),
    false,
    'no request should have queued a second hash'
  );
  // One derivation (~0.2-0.3 s) plus twenty cheap refusals; one hash per
  // request would take seconds.
  assert.ok(elapsed < 1500, `setup burst took ${elapsed} ms`);

  // The account that won still works.
  const ok = await adminFetch(adminPort, '/api/settings', { headers: { Authorization: adminAuth() } });
  assert.equal(ok.res.status, 200, 'expected the winning credentials to log in');
});

test('admin API: a hash stored at the old scrypt cost still logs in and is upgraded', async (t) => {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = path.join(TMP_DIR, `upgrade-${process.pid}-${Date.now()}.db`);
  t.after(() => {
    for (const file of [dbPath, dbPath + '-wal', dbPath + '-shm']) fs.rmSync(file, { force: true });
  });

  const adminPort = nextAdminPort();
  const first = await startRelay({ ADMIN_PORT: String(adminPort) }, { dbPath, keepDbFiles: true });
  t.after(() => first.kill());
  await setupAdmin(adminPort);
  await first.kill();

  // Rewrite the stored hash the way an older release left it: `salt$hash` at
  // Node's default scrypt cost (N=2^14, 16 MiB), which is too cheap.
  const salt = randomBytes(16).toString('hex');
  const legacy = `${salt}$${scryptSync(ADMIN_PASS, salt, 64).toString('hex')}`;
  const seed = new Database(dbPath);
  const seeded = seed.prepare('UPDATE settings SET value = ? WHERE key = ?').run(legacy, 'ADMIN_HASH');
  assert.equal(seeded.changes, 1, 'expected to overwrite the stored hash with the legacy format');
  seed.close();

  const second = await startRelay({ ADMIN_PORT: String(adminPort) }, { dbPath, keepDbFiles: true });
  t.after(() => second.kill());

  // The old record must still authenticate - nobody is locked out - and the
  // login rewrites it at the current cost.
  const ok = await adminFetch(adminPort, '/api/settings', { headers: { Authorization: adminAuth() } });
  assert.equal(ok.res.status, 200, 'an old hash must still log in');

  const check = new Database(dbPath, { readonly: true });
  const stored = check.prepare("SELECT value FROM settings WHERE key = 'ADMIN_HASH'").get().value;
  check.close();
  assert.match(stored, /^scrypt\$131072\$8\$1\$/, 'expected the hash to be rewritten at the current cost');

  // The rewritten record is still checked against the password, right and wrong.
  const again = await adminFetch(adminPort, '/api/settings', { headers: { Authorization: adminAuth() } });
  assert.equal(again.res.status, 200, 'the upgraded hash must accept the same password');
  const wrong = await adminFetch(adminPort, '/api/settings', {
    headers: { Authorization: 'Basic ' + Buffer.from(`${ADMIN_USER}:wrongpass`).toString('base64') },
  });
  assert.equal(wrong.res.status, 401, 'the upgraded hash must still reject a wrong password');
});

