'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const Database = require('better-sqlite3');

const { startRelay } = require('./helpers');
const { nextAdminPort, adminFetch, adminAuth, setupAdmin } = require('./admin-helpers');

async function putSetting(adminPort, key, value) {
  const res = await adminFetch(adminPort, '/api/settings', {
    method: 'PUT',
    headers: { Authorization: adminAuth(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ values: { [key]: value } }),
  });
  assert.equal(res.res.status, 200);
}

test('admin API: the audit log pages newest-first and reports its retention cap', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);

  for (const name of ['Audit Page A', 'Audit Page B', 'Audit Page C']) {
    await putSetting(adminPort, 'RELAY_NAME', name);
  }

  const first = await adminFetch(adminPort, '/api/audit?limit=2', {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(first.res.status, 200);
  assert.equal(first.body.entries.length, 2);
  assert.ok(first.body.total >= 4, `expected setup and three changes, got ${first.body.total}`);
  assert.equal(first.body.retention, 1000, 'the cap is reported so the panel can show it');
  assert.match(first.body.entries[0].detail, /Audit Page C/, 'newest entry first');
  assert.match(first.body.entries[1].detail, /Audit Page B/);

  const second = await adminFetch(adminPort, '/api/audit?limit=2&offset=2', {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(second.res.status, 200);
  assert.equal(second.body.entries.length, 2);
  const key = (entry) => `${entry.ts}|${entry.action}|${entry.detail}`;
  const seen = new Set(first.body.entries.map(key));
  assert.equal(
    second.body.entries.some((entry) => seen.has(key(entry))),
    false,
    'pages must not overlap'
  );
  assert.match(second.body.entries[0].detail, /Audit Page A/);

  // An offset past the end is an empty page, not an error.
  const past = await adminFetch(adminPort, '/api/audit?limit=2&offset=100', {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(past.res.status, 200);
  assert.deepEqual(past.body.entries, []);
  assert.equal(past.body.total, first.body.total, 'the total does not depend on the page');
});

test('admin API: the audit log caps its table at 1,000 entries and keeps the newest', async (t) => {
  const adminPort = nextAdminPort();
  const relay = await startRelay({ ADMIN_PORT: String(adminPort) }, { keepDbFiles: true });
  t.after(() => relay.kill());
  await setupAdmin(adminPort);
  await relay.kill();

  // Fill the table past the cap behind the relay's back, the way an older
  // build (which pruned only when it happened to write) could leave it.
  const db = new Database(relay.dbPath);
  const insert = db.prepare('INSERT INTO audit_log (ts, action, ip, detail) VALUES (?, ?, ?, ?)');
  const now = Math.floor(Date.now() / 1000);
  db.transaction(() => {
    for (let i = 0; i < 1050; i++) insert.run(now - i, 'test_fill', null, `fill ${i}`);
  })();
  db.close();

  const restarted = await startRelay(
    { ADMIN_PORT: String(adminPort) },
    { dbPath: relay.dbPath, keepDbFiles: true }
  );
  t.after(() => restarted.kill());

  const first = await adminFetch(adminPort, '/api/audit?limit=1', {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(first.body.retention, 1000);
  assert.equal(first.body.total, 1000, 'startup trims an oversized table to the cap');
  assert.equal(first.body.entries.length, 1);

  const pages = [
    ...(await adminFetch(adminPort, '/api/audit?limit=500', { headers: { Authorization: adminAuth() } })).body.entries,
    ...(await adminFetch(adminPort, '/api/audit?limit=500&offset=500', { headers: { Authorization: adminAuth() } })).body.entries,
  ];
  const details = pages.map((entry) => entry.detail);
  assert.equal(details.includes('fill 0'), false, 'the oldest entries are pruned');
  assert.equal(details.includes('fill 1049'), true, 'the newest entries are kept');

  await putSetting(adminPort, 'RELAY_NAME', 'Audit Cap After Restart');
  const after = await adminFetch(adminPort, '/api/audit?limit=1', {
    headers: { Authorization: adminAuth() },
  });
  assert.equal(after.body.total, 1000, 'writing past the cap prunes instead of growing');
  assert.match(after.body.entries[0].detail, /Audit Cap After Restart/);
});
