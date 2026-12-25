'use strict';

// Regression tests for the repository audit: each test pins one defect that
// was fixed so it cannot quietly return.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { PORT, makeEvent, startRelay, connect, connectUntilWelcome, wait, waitFor } = require('./helpers');
const { nextAdminPort, adminFetch, adminAuth, setupAdmin, ADMIN_USER } = require('./admin-helpers');

// Send a WebSocket upgrade and reset the TCP connection as soon as the relay
// answers, the way a client that drops the line mid-handshake would.
function upgradeThenReset(headers) {
  return new Promise((resolve) => {
    const socket = net.connect(PORT, '127.0.0.1', () => {
      const extra = Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`).join('');
      socket.write(
        'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
          'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' +
          extra +
          '\r\n'
      );
    });
    socket.once('data', (chunk) => {
      socket.resetAndDestroy();
      resolve(chunk.toString().split('\r\n')[0]);
    });
    socket.on('error', () => {});
  });
}

test('a banned client that resets its connection after the 403 cannot crash the relay', async (t) => {
  const relay = await startRelay({ AUTOBAN_STRIKES: '1' });
  t.after(() => relay.kill());
  const banned = { 'CF-Connecting-IP': '203.0.113.60' };

  const client = await connect(PORT, banned);
  const event = makeEvent();
  event.content = 'tampered';
  client.ws.send(JSON.stringify(['EVENT', event]));
  await waitFor(() => client.ws.readyState === client.ws.CLOSED);

  for (let i = 0; i < 3; i++) {
    assert.equal(await upgradeThenReset(banned), 'HTTP/1.1 403 Forbidden');
  }
  await wait(300);
  assert.ok(relay.alive(), `relay died after a reset upgrade:\n${relay.stderr}`);
  const other = await connect(PORT, { 'CF-Connecting-IP': '203.0.113.61' });
  other.ws.close();
});

test('NIP-11 is served for an Accept header listing several types or parameters', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  for (const accept of ['application/nostr+json, */*', 'text/html;q=0.5, Application/Nostr+JSON; q=1']) {
    const res = await fetch(`http://127.0.0.1:${PORT}/`, { headers: { Accept: accept } });
    assert.equal(res.status, 200, accept);
    assert.equal(res.headers.get('content-type'), 'application/nostr+json');
    assert.equal((await res.json()).software, 'locapeer-relay');
  }
  const withQuery = await fetch(`http://127.0.0.1:${PORT}/?probe=1`, { headers: { Accept: 'application/nostr+json' } });
  assert.equal(withQuery.status, 200);
  const plain = await fetch(`http://127.0.0.1:${PORT}/`, { headers: { Accept: 'text/html' } });
  assert.equal(plain.status, 426);
});

test('AUTH on a relay that does not use it is declined without counting as a malformed message', async (t) => {
  // Neither private mode nor gift-wrap read checks: the relay has no use for AUTH.
  const relay = await startRelay({ AUTOBAN_STRIKES: '1', GIFT_WRAP_READ_AUTH: '0' });
  t.after(() => relay.kill());
  const headers = { 'CF-Connecting-IP': '203.0.113.62' };

  const client = await connect(PORT, headers);
  const auth = makeEvent({ kind: 22242, content: '', tags: [['challenge', 'x'], ['relay', 'ws://127.0.0.1']] });
  client.ws.send(JSON.stringify(['AUTH', auth]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === auth.id)));
  const reply = client.messages.find((m) => m[0] === 'OK' && m[1] === auth.id);
  assert.equal(reply[2], false);
  assert.match(reply[3], /^restricted:/);

  // One strike would have banned the address; it must still be connected.
  await wait(200);
  assert.equal(client.ws.readyState, client.ws.OPEN);
  client.ws.close();
});

test('admin API refuses cross-site state changes, including first-run setup', async (t) => {
  const port = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(port) });
  t.after(() => relay.kill());
  const json = { 'Content-Type': 'application/json' };
  const setupBody = JSON.stringify({ username: 'intruder', password: 'longenough' });

  // A page on another site cannot create the admin account...
  for (const crossSite of [
    { Origin: 'https://evil.example' },
    { Origin: 'null' },
    { 'Sec-Fetch-Site': 'cross-site', Origin: `http://127.0.0.1:${port}` },
    { 'Sec-Fetch-Site': 'same-site' },
  ]) {
    const res = await adminFetch(port, '/api/setup', {
      method: 'POST',
      headers: { ...json, ...crossSite },
      body: setupBody,
    });
    assert.equal(res.res.status, 403, JSON.stringify(crossSite));
  }
  assert.equal((await adminFetch(port, '/api/status')).body.setupRequired, true);

  // ...while the panel itself (same origin) and non-browser clients work.
  await setupAdmin(port);
  const auth = { Authorization: adminAuth(), ...json };
  const sameOrigin = await adminFetch(port, '/api/settings', {
    method: 'PUT',
    headers: { ...auth, Origin: `http://127.0.0.1:${port}`, 'Sec-Fetch-Site': 'same-origin' },
    body: JSON.stringify({ values: { MAX_SUBS: 21 } }),
  });
  assert.equal(sameOrigin.res.status, 200);

  // Valid credentials do not make a forged request acceptable.
  const forged = await adminFetch(port, '/api/credentials', {
    method: 'POST',
    headers: { ...auth, Origin: 'https://evil.example' },
    body: JSON.stringify({ username: 'intruder', password: 'longenough' }),
  });
  assert.equal(forged.res.status, 403);
  const still = await adminFetch(port, '/api/stats', { headers: { Authorization: adminAuth() } });
  assert.equal(still.res.status, 200, `credentials for ${ADMIN_USER} must be unchanged`);

  // Read-only requests are not affected by the guard.
  const read = await adminFetch(port, '/api/stats', {
    headers: { Authorization: adminAuth(), Origin: 'https://evil.example' },
  });
  assert.equal(read.res.status, 200);
});

test('admin API answers 400 for malformed bodies and JSON content types for throttling', async (t) => {
  const port = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(port) });
  t.after(() => relay.kill());

  for (const body of ['{not json', '[1,2]', 'null']) {
    const res = await adminFetch(port, '/api/setup', { method: 'POST', body });
    assert.equal(res.res.status, 400, body);
  }
  await setupAdmin(port);
  const bad = 'Basic ' + Buffer.from('admin:wrong-password').toString('base64');
  let last;
  for (let i = 0; i < 6; i++) last = await adminFetch(port, '/api/stats', { headers: { Authorization: bad } });
  assert.equal(last.res.status, 429);
  assert.match(last.res.headers.get('content-type'), /^application\/json/);
  assert.ok(last.body.retryAfterSeconds > 0);
});

test('a PORT with trailing garbage is refused at startup', async (t) => {
  // The database opens while modules load, before the port is checked.
  const dbPath = path.join(__dirname, '.tmp', `port-${process.pid}.db`);
  t.after(() => {
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(dbPath + suffix, { force: true });
  });
  const child = spawn(process.execPath, [path.join(__dirname, '..', 'dist', 'index.js')], {
    env: { ...process.env, PORT: '7777abc', DB_PATH: dbPath },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  const code = await new Promise((resolve) => child.once('exit', resolve));
  assert.equal(code, 1);
  assert.match(stderr, /Invalid PORT "7777abc"/);
});

test('shutdown finishes promptly while an admin live-stats stream is open', async (t) => {
  const port = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(port) });
  t.after(() => relay.kill());
  await setupAdmin(port);

  const controller = new AbortController();
  const stream = await fetch(`http://127.0.0.1:${port}/api/stats/stream`, {
    headers: { Authorization: adminAuth() },
    signal: controller.signal,
  });
  assert.equal(stream.status, 200);
  t.after(() => controller.abort());

  const started = Date.now();
  relay.child.kill('SIGTERM');
  const code = await new Promise((resolve) => relay.child.once('exit', resolve));
  assert.equal(code, 0);
  assert.ok(Date.now() - started < 3000, 'expected a prompt graceful exit');
});

test('a wrong admin username takes as long to refuse as a wrong password', async (t) => {
  const port = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(port) });
  t.after(() => relay.kill());
  await setupAdmin(port);

  const basic = (user, pass) => 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64');
  async function timeLogin(authorization) {
    const started = process.hrtime.bigint();
    const { res } = await adminFetch(port, '/api/stats', { headers: { Authorization: authorization } });
    assert.equal(res.status, 401);
    return Number(process.hrtime.bigint() - started) / 1e6;
  }

  // Four failures in total stay under the five-failure lockout. The fastest of
  // each pair is compared, so a scheduling hiccup cannot make either side slow.
  const wrongPassword = Math.min(
    await timeLogin(basic(ADMIN_USER, 'not-the-password-1')),
    await timeLogin(basic(ADMIN_USER, 'not-the-password-2'))
  );
  const wrongUsername = Math.min(
    await timeLogin(basic('not-the-admin', 'not-the-password-3')),
    await timeLogin(basic('not-the-admin', 'not-the-password-4'))
  );
  // Before the fix a wrong username was refused before scrypt ran: ~1 ms
  // against ~300 ms. Both now run the full derivation.
  assert.ok(
    wrongUsername > wrongPassword * 0.4,
    `wrong username refused in ${wrongUsername.toFixed(1)} ms, wrong password in ${wrongPassword.toFixed(1)} ms`
  );
});

// ---------------------------------------------------------------------------
// Second audit pass
// ---------------------------------------------------------------------------

test('subscription filters are bounded per connection and unknown fields are not counted', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const client = await connect();
  const closedFor = (id) => client.messages.find((m) => m[0] === 'CLOSED' && m[1] === id);
  const eoseFor = (id) => client.messages.some((m) => m[0] === 'EOSE' && m[1] === id);

  // Unknown fields are ignored and dropped, so a large one costs nothing.
  client.ws.send(JSON.stringify(['REQ', 'junk', { kinds: [1], padding: 'x'.repeat(400_000) }]));
  assert.ok(await waitFor(() => eoseFor('junk')), 'unknown fields must not count against the budget');

  // ~180 KB of tag values fits once; a second subscription would pass 256 KiB.
  const heavy = { '#t': Array.from({ length: 90 }, (_, i) => `${i}`.padEnd(2000, 'v')) };
  client.ws.send(JSON.stringify(['REQ', 'a', heavy]));
  assert.ok(await waitFor(() => eoseFor('a')));
  client.ws.send(JSON.stringify(['REQ', 'b', heavy]));
  assert.ok(await waitFor(() => closedFor('b')), 'expected the over-budget REQ to be CLOSED');
  assert.match(closedFor('b')[2], /^error: .*too large/);

  // Replacing a subscription reuses its share, and CLOSE releases it.
  client.ws.send(JSON.stringify(['REQ', 'a', heavy]));
  await wait(200);
  assert.equal(client.messages.filter((m) => m[0] === 'CLOSED' && m[1] === 'a').length, 0);
  client.ws.send(JSON.stringify(['CLOSE', 'a']));
  client.ws.send(JSON.stringify(['REQ', 'c', heavy]));
  assert.ok(await waitFor(() => eoseFor('c')), 'expected CLOSE to free the budget');
  assert.equal(client.ws.readyState, client.ws.OPEN, 'over-budget REQs are not punished');
  client.ws.close();
});

test('filters with too many tag keys or non-hex ids/authors are malformed', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const client = await connect();
  const tooManyTags = {};
  for (let i = 0; i < 17; i++) tooManyTags['#' + String.fromCharCode(97 + i)] = ['x'];
  for (const filter of [tooManyTags, { authors: ['XYZ'] }, { ids: [''] }, { authors: ['a'.repeat(65)] }]) {
    const before = client.messages.length;
    client.ws.send(JSON.stringify(['REQ', 'bad', filter]));
    assert.ok(
      await waitFor(() => client.messages.slice(before).some((m) => m[0] === 'NOTICE' && m[1] === 'invalid: malformed filter')),
      JSON.stringify(filter).slice(0, 80)
    );
  }
  // Sixteen tag keys and a lowercase hex prefix are fine.
  const sixteen = {};
  for (let i = 0; i < 16; i++) sixteen['#' + String.fromCharCode(97 + i)] = ['x'];
  client.ws.send(JSON.stringify(['REQ', 'ok', { ...sixteen, authors: ['ab12'] }]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'ok')));
  client.ws.close();
});

test('an author prefix matches by index range, including the hex boundaries', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const client = await connect();
  const events = [makeEvent({ content: 'one' }), makeEvent({ content: 'two' })];
  for (const event of events) client.ws.send(JSON.stringify(['EVENT', event]));
  await waitFor(() => client.messages.filter((m) => m[0] === 'OK').length === 2);

  for (const event of events) {
    for (const len of [1, 7, 63]) {
      const id = `p${len}-${event.id.slice(0, 6)}`;
      client.ws.send(JSON.stringify(['REQ', id, { authors: [event.pubkey.slice(0, len)], ids: [event.id] }]));
      assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === id)));
      assert.ok(client.messages.some((m) => m[0] === 'EVENT' && m[1] === id && m[2].id === event.id), `prefix length ${len}`);
    }
  }
  client.ws.close();
});

test('the subscription cap answers CLOSED and empty subscription ids are refused', async (t) => {
  const relay = await startRelay({ MAX_SUBS: '1' });
  t.after(() => relay.kill());
  const client = await connect();
  client.ws.send(JSON.stringify(['REQ', 'first', { kinds: [1] }]));
  client.ws.send(JSON.stringify(['REQ', 'second', { kinds: [1] }]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'CLOSED' && m[1] === 'second')));
  client.ws.send(JSON.stringify(['REQ', '', { kinds: [1] }]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'NOTICE' && m[1].startsWith('invalid: subscription id'))));
  client.ws.close();
});

test('an EVENT the database cannot store is answered with OK false "error:"', async (t) => {
  const relay = await startRelay({}, { keepDbFiles: true });
  t.after(async () => {
    await relay.kill();
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(relay.dbPath + suffix, { force: true });
  });
  // Welcomed, so the relay has finished the writes that admit a connection:
  // locked out of those, it refuses the client instead.
  const client = await connectUntilWelcome(PORT);

  // Hold the write lock past the relay's 5 s busy timeout.
  const Database = require('better-sqlite3');
  const blocker = new Database(relay.dbPath);
  blocker.exec('BEGIN IMMEDIATE');
  // Let the relay's once-a-second stats write come due first. It must give up at
  // once: waiting for the lock too would double the wait for this answer.
  await wait(1200);
  const event = makeEvent({ content: 'while locked' });
  client.ws.send(JSON.stringify(['EVENT', event]));
  const answered = await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id), 9000);
  blocker.exec('ROLLBACK');
  blocker.close();

  assert.ok(answered, 'expected an OK for the event');
  const ok = client.messages.find((m) => m[0] === 'OK' && m[1] === event.id);
  assert.equal(ok[2], false);
  assert.match(ok[3], /^error:/);

  // Once the lock is gone the same event is stored normally.
  client.ws.send(JSON.stringify(['EVENT', event]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'OK' && m[1] === event.id && m[2] === true)));
  client.ws.close();
});

test('an over-budget replacement REQ closes the subscription it would have replaced', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());
  const client = await connect();
  const publisher = await connect();

  // A small live subscription, then a heavy one taking most of the budget.
  client.ws.send(JSON.stringify(['REQ', 'live', { kinds: [1] }]));
  const heavy = { '#t': Array.from({ length: 90 }, (_, i) => `${i}`.padEnd(2000, 'v')) };
  client.ws.send(JSON.stringify(['REQ', 'big', heavy]));
  assert.ok(await waitFor(() => ['live', 'big'].every((id) => client.messages.some((m) => m[0] === 'EOSE' && m[1] === id))));

  // Replacing "live" with another heavy filter is over budget and is refused...
  client.ws.send(JSON.stringify(['REQ', 'live', { ...heavy, kinds: [1] }]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'CLOSED' && m[1] === 'live')));

  // ...and the old "live" subscription is gone: no events arrive under it.
  const event = makeEvent({ content: 'after close' });
  publisher.ws.send(JSON.stringify(['EVENT', event]));
  assert.ok(await waitFor(() => publisher.messages.some((m) => m[0] === 'OK' && m[1] === event.id)));
  await wait(300);
  assert.equal(client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'live').length, 0);

  // Its share of the budget was released too.
  client.ws.send(JSON.stringify(['REQ', 'again', { kinds: [1] }]));
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'again')));
  client.ws.close();
  publisher.ws.close();
});
