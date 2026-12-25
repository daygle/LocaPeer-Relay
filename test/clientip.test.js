'use strict';

// Which peers may name the client's address in CF-Connecting-IP. These call
// dist/clientip directly with the setting stubbed: the panel refuses a bad list,
// so entries it would reject can only be put in front of the parser this way.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const dbPath = path.join(os.tmpdir(), `locapeer-clientip-${process.pid}-${Date.now()}.db`);
// db.ts opens the database at import time, so the path has to be set first.
process.env.DB_PATH = dbPath;

const { getClientIp } = require('../dist/clientip');
const { settings } = require('../dist/settings');

process.on('exit', () => {
  for (const file of [dbPath, dbPath + '-wal', dbPath + '-shm']) fs.rmSync(file, { force: true });
});

const CLIENT = '198.51.100.7';

function trusts(t, list, peer) {
  t.mock.method(settings, 'getInt', () => 1);
  t.mock.method(settings, 'getString', (key) => (key === 'TRUSTED_PROXY_CIDRS' ? list : ''));
  const ip = getClientIp({ socket: { remoteAddress: peer }, headers: { 'cf-connecting-ip': CLIENT } });
  t.mock.restoreAll();
  assert.ok(ip === CLIENT || ip === peer, `unexpected address ${ip}`);
  return ip === CLIENT;
}

test('trusted proxies: a bad entry is skipped and the rest of the list still works', (t) => {
  const bad = ['not-an-ip', '10.0.0.0/', '10.0.0.0/33', '10.0.0.0/-1', '10.0.0.0/8/8', '10.0.0.0/1e1', 'fd00::/129', ''];
  for (const entry of bad) {
    const list = `${entry}, 203.0.113.0/24, 2001:db8::/32`;
    assert.equal(trusts(t, list, '203.0.113.9'), true, `"${entry}" must not disable the entries after it`);
    assert.equal(trusts(t, list, '2001:db8::1'), true, `"${entry}" must not disable the entries after it`);
    // "10.0.0.0/" read as a /0 would trust every address.
    for (const peer of ['8.8.8.8', '10.0.0.1', '2606:4700::1']) {
      assert.equal(trusts(t, list, peer), false, `"${entry}" must not make ${peer} trusted`);
    }
  }
});

test('trusted proxies: a list of only bad entries trusts nobody', (t) => {
  for (const peer of ['8.8.8.8', '127.0.0.1', '10.0.0.1', '::1']) {
    assert.equal(trusts(t, 'not-an-ip, 10.0.0.0/', peer), false, peer);
  }
});

test('trusted proxies: IPv4 and IPv4-mapped forms of a peer match the same entries', (t) => {
  assert.equal(trusts(t, '203.0.113.5', '203.0.113.5'), true);
  assert.equal(trusts(t, '203.0.113.5', '::ffff:203.0.113.5'), true);
  assert.equal(trusts(t, '203.0.113.5', '::ffff:203.0.113.6'), false);
  assert.equal(trusts(t, '::ffff:203.0.113.5', '::ffff:203.0.113.5'), true);
});
