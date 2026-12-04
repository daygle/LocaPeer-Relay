'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes } = require('node:crypto');

const { makeEvent, startRelay, connect, waitFor } = require('./helpers');

// ---------------------------------------------------------------------------
// NIP-01 replaceable and addressable events
// ---------------------------------------------------------------------------

test('replaceable and addressable events keep only the newest version', async (t) => {
  const relay = await startRelay();
  t.after(() => relay.kill());

  const client = await connect();
  const now = Math.floor(Date.now() / 1000);
  // Replaceable identity includes the author, so versions must share a key.
  const priv = randomBytes(32);
  const publish = async (event) => {
    const from = client.messages.length;
    client.ws.send(JSON.stringify(['EVENT', event]));
    await waitFor(() => client.messages.slice(from).some((m) => m[0] === 'OK' && m[1] === event.id));
    return client.messages.slice(from).find((m) => m[0] === 'OK' && m[1] === event.id);
  };

  // Kind 0 profile metadata: the newer version replaces the older one.
  const oldProfile = makeEvent({ kind: 0, createdAt: now - 10, priv, content: 'old profile' });
  assert.equal((await publish(oldProfile))[2], true);
  const newProfile = makeEvent({ kind: 0, createdAt: now, priv, content: 'new profile' });
  assert.equal((await publish(newProfile))[2], true);

  // An older version arriving late is refused, not stored next to it.
  const staleProfile = makeEvent({ kind: 0, createdAt: now - 5, priv, content: 'stale profile' });
  const staleOk = await publish(staleProfile);
  assert.equal(staleOk[2], false);
  assert.match(staleOk[3], /newer version/);

  // Addressable events replace within the same d tag and coexist across tags.
  const addrOld = makeEvent({ kind: 30000, createdAt: now - 10, priv, tags: [['d', 'settings']], content: 'v1' });
  assert.equal((await publish(addrOld))[2], true);
  const addrNew = makeEvent({ kind: 30000, createdAt: now, priv, tags: [['d', 'settings']], content: 'v2' });
  assert.equal((await publish(addrNew))[2], true);
  const addrOther = makeEvent({ kind: 30000, createdAt: now + 1, priv, tags: [['d', 'other'], ['d', 'settings']], content: 'other' });
  assert.equal((await publish(addrOther))[2], true);
  const addrEmpty = makeEvent({ kind: 30000, createdAt: now + 2, priv, tags: [['d'], ['d', 'settings']], content: 'empty' });
  assert.equal((await publish(addrEmpty))[2], true);

  // A created_at tie goes to the lowest id, whichever order they arrive in.
  const tie = now + 1;
  const tieA = makeEvent({ kind: 10000, createdAt: tie, priv, content: 'tie a' });
  const tieB = makeEvent({ kind: 10000, createdAt: tie, priv, content: 'tie b' });
  const [lowId, highId] = tieA.id < tieB.id ? [tieA, tieB] : [tieB, tieA];
  assert.equal((await publish(highId))[2], true);
  assert.equal((await publish(lowId))[2], true);
  const tieLost = await publish(highId);
  assert.equal(tieLost[2], false, 'the higher id must lose a created_at tie');

  client.ws.send(JSON.stringify(['REQ', 'versions', { kinds: [0, 10000, 30000] }]));
  assert.equal(
    await waitFor(() => client.messages.some((m) => m[0] === 'EOSE' && m[1] === 'versions')),
    true,
    'expected EOSE'
  );
  const served = client.messages.filter((m) => m[0] === 'EVENT' && m[1] === 'versions').map((m) => m[2]);
  client.ws.close();

  assert.deepEqual(
    served.map((e) => e.id).sort(),
    [newProfile.id, lowId.id, addrNew.id, addrOther.id, addrEmpty.id].sort(),
    'only the newest version of each identity may be served'
  );
});

