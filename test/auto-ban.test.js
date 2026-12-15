'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const WebSocket = require('ws');
const { PORT, makeEvent, startRelay, connect, wait, waitFor, noticesOf, upgradeOutcome } = require('./helpers');
const { nextAdminPort, adminFetch, adminAuth, setupAdmin } = require('./admin-helpers');

// ---------------------------------------------------------------------------
// Auto-ban
// ---------------------------------------------------------------------------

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


test('auto-ban: WebSocket framing violations (oversized frames) count toward a ban', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort), AUTOBAN_STRIKES: '4' });
  t.after(() => relay.kill());
  const bad = { 'CF-Connecting-IP': '203.0.113.70' };

  // Each frame over the 1 MB limit closes the connection and adds 2 strikes.
  for (let i = 0; i < 2; i++) {
    const client = await connect(PORT, bad);
    const closed = new Promise((resolve) => client.ws.on('close', resolve));
    client.ws.send('x'.repeat(1024 * 1024 + 1));
    await closed;
  }

  assert.equal(await upgradeOutcome(bad), 403, 'expected the address to be banned');
  const list = await (await fetch(`http://127.0.0.1:${adminPort}/api/banlist.txt`)).text();
  assert.equal(list, '203.0.113.70\n');
});

test('auto-ban: a forged NIP-42 proof is an invalid event; a stale challenge is not', async (t) => {
  const priv = require('node:crypto').randomBytes(32);
  const url = `ws://127.0.0.1:${PORT}/`;
  const relay = await startRelay({
    AUTOBAN_STRIKES: '2',
    PRIVATE_RELAY_ENABLED: '1',
    PRIVATE_RELAY_URL: url,
    PRIVATE_RELAY_PUBKEYS: makeEvent({ priv }).pubkey,
  });
  t.after(() => relay.kill());
  const headers = { 'CF-Connecting-IP': '203.0.113.71' };

  const client = await connect(PORT, headers);
  assert.ok(await waitFor(() => client.messages.some((m) => m[0] === 'AUTH')));
  const closed = new Promise((resolve) => client.ws.on('close', resolve));

  // Well-formed but for an old challenge: refused, never punished.
  for (let i = 0; i < 3; i++) {
    const stale = makeEvent({ priv, kind: 22242, content: '', tags: [['relay', url], ['challenge', `old-${i}`]] });
    client.ws.send(JSON.stringify(['AUTH', stale]));
  }
  await wait(300);
  assert.equal(client.ws.readyState, client.ws.OPEN, 'a stale challenge must not count as an offence');

  // A bad signature counts like any invalid event: two strikes ban here.
  for (let i = 0; i < 2; i++) {
    const forged = makeEvent({ priv, kind: 22242, content: '', tags: [['relay', url], ['challenge', 'x']] });
    forged.sig = '0'.repeat(128);
    client.ws.send(JSON.stringify(['AUTH', forged]));
  }
  await closed;
  assert.equal(await upgradeOutcome(headers), 403);
});

test('auto-ban: a CLOSE without a string subscription id is a malformed message', async (t) => {
  const relay = await startRelay({ AUTOBAN_STRIKES: '2' });
  t.after(() => relay.kill());
  const headers = { 'CF-Connecting-IP': '203.0.113.72' };
  const client = await connect(PORT, headers);
  const closed = new Promise((resolve) => client.ws.on('close', resolve));
  client.ws.send(JSON.stringify(['CLOSE', 42]));
  client.ws.send(JSON.stringify(['CLOSE', { id: 'x' }]));
  await closed;
  assert.equal(await upgradeOutcome(headers), 403);
});
