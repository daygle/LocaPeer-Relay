'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');
const { PORT, connect, makeEvent, startRelay, waitFor } = require('./helpers');
const { nextAdminPort, adminFetch, adminAuth, setupAdmin } = require('./admin-helpers');

function configure(port, values) {
  return adminFetch(port, '/api/settings', {
    method: 'PUT',
    headers: { Authorization: adminAuth(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ values }),
  });
}

test('configuration validates startup overrides and resets saved settings to their source', async (t) => {
  const port = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(port), MAX_SUBS: '-1', MAX_FILTERS: '7' });
  t.after(() => relay.kill());
  await setupAdmin(port);
  assert.equal((await adminFetch(port, '/api/logs')).res.status, 401);
  const logs = await adminFetch(port, '/api/logs', { headers: { Authorization: adminAuth() } });
  assert.ok(logs.body.issues.some((issue) => issue.level === 'error' && issue.message.includes('MAX_SUBS')));

  const initial = await adminFetch(port, '/api/settings', { headers: { Authorization: adminAuth() } });
  assert.equal(initial.body.values.MAX_SUBS, '20');
  assert.equal(initial.body.sources.MAX_SUBS, 'default');
  assert.equal(initial.body.sources.MAX_FILTERS, 'environment');

  assert.equal((await configure(port, { MAX_FILTERS: '8', TRUSTED_PROXY_CIDRS: '127.0.0.1/33' })).res.status, 400);
  assert.equal((await configure(port, { MAX_FILTERS: '8' })).body.sources.MAX_FILTERS, 'saved');
  const reset = await configure(port, { MAX_FILTERS: null });
  assert.equal(reset.body.values.MAX_FILTERS, '7');
  assert.equal(reset.body.sources.MAX_FILTERS, 'environment');

  const protectedRoutes = await configure(port, { BANLIST_ENABLED: '0', METRICS_TOKEN: 'scrape-test' });
  assert.equal(protectedRoutes.res.status, 200);
  assert.equal((await adminFetch(port, '/api/banlist.txt')).res.status, 404);
  assert.equal((await adminFetch(port, '/metrics')).res.status, 401);
  assert.equal((await adminFetch(port, '/metrics', { headers: { Authorization: 'Bearer scrape-test' } })).res.status, 200);
  assert.equal((await configure(port, { METRICS_ENABLED: '0' })).res.status, 200);
  assert.equal((await adminFetch(port, '/metrics', { headers: { Authorization: 'Bearer scrape-test' } })).res.status, 404);
});

test('private relay authenticates allowed readers and writers and applies allowlist changes', async (t) => {
  const port = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(port) });
  t.after(() => relay.kill());
  await setupAdmin(port);

  const privateKey = randomBytes(32);
  const event = makeEvent({ priv: privateKey, content: 'Private relay integration test' });
  const url = `ws://127.0.0.1:${PORT}`;
  assert.equal((await configure(port, { PRIVATE_RELAY_ENABLED: '1' })).res.status, 400);
  const enabled = await configure(port, {
    PRIVATE_RELAY_ENABLED: '1', PRIVATE_RELAY_PUBKEYS: event.pubkey, PRIVATE_RELAY_URL: url,
  });
  assert.equal(enabled.res.status, 200);

  const client = await connect();
  t.after(() => client.ws.terminate());
  const auth = () => client.messages.find((frame) => frame[0] === 'AUTH');
  const answer = (id, accepted) => client.messages.find((frame) => frame[0] === 'OK' && frame[1] === id && frame[2] === accepted);
  assert.ok(await waitFor(auth));
  const authTags = [['relay', url], ['challenge', auth()[1]]];
  client.ws.send(JSON.stringify(['REQ', 'before-auth', { ids: [event.id] }]));
  assert.ok(await waitFor(() => client.messages.some((frame) => frame[0] === 'CLOSED' && frame[1] === 'before-auth')));

  const outsider = makeEvent({ kind: 22242, content: '', tags: authTags });
  client.ws.send(JSON.stringify(['AUTH', outsider]));
  assert.ok(await waitFor(() => answer(outsider.id, false)));

  const proof = makeEvent({ priv: privateKey, kind: 22242, content: '', tags: authTags });
  client.ws.send(JSON.stringify(['AUTH', proof]));
  assert.ok(await waitFor(() => answer(proof.id, true)));
  client.ws.send(JSON.stringify(['EVENT', event]));
  assert.ok(await waitFor(() => answer(event.id, true)));
  client.ws.send(JSON.stringify(['REQ', 'after-auth', { ids: [event.id, proof.id] }]));
  assert.ok(await waitFor(() => client.messages.some((frame) => frame[0] === 'EOSE' && frame[1] === 'after-auth')));
  assert.deepEqual(client.messages.filter((frame) => frame[0] === 'EVENT').map((frame) => frame[2].id), [event.id]);

  assert.equal((await configure(port, { PRIVATE_RELAY_PUBKEYS: outsider.pubkey })).res.status, 200);
  client.ws.send(JSON.stringify(['REQ', 'revoked', { ids: [event.id] }]));
  assert.ok(await waitFor(() => client.messages.some((frame) => frame[0] === 'CLOSED' && frame[1] === 'revoked')));
});
