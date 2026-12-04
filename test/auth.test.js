'use strict';

// The account paths share one queue for scrypt derivations (four running, eight
// waiting). A burst big enough to fill it must come back as an error result, not
// as a rejected promise: a rejection would unwind into the request handler and
// answer 500 instead of telling the panel what happened.
//
// These call dist/auth directly against a database of their own, so no relay
// process is needed. Like the other suites they run after the build.

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const dbPath = path.join(os.tmpdir(), `locapeer-auth-${process.pid}-${Date.now()}.db`);
// db.ts opens the database at import time, so the path has to be set first.
process.env.DB_PATH = dbPath;

const { createAdminAccount, changeAdminCredentials, verifyAdmin } = require('../dist/auth');


const BUSY = /busy hashing passwords/i;
const isBusy = (errors) => errors.some((e) => BUSY.test(e.message));

process.on('exit', () => {
  for (const file of [dbPath, dbPath + '-wal', dbPath + '-shm']) fs.rmSync(file, { force: true });
});

test('createAdminAccount: a full hash queue is an error result, not a rejection', async () => {
  // 30 at once against a queue of 12 (four running, eight waiting).
  const attempts = await Promise.all(
    Array.from({ length: 30 }, () => createAdminAccount('admin', 'passw0rd12'))
  );

  for (const errors of attempts) {
    assert.ok(Array.isArray(errors), 'every attempt must resolve with an error list');
  }
  assert.equal(
    attempts.filter((errors) => errors.length === 0).length,
    1,
    'exactly one setup should win'
  );

  const busy = attempts.filter(isBusy);
  assert.ok(busy.length > 0, 'expected at least one attempt to be refused by the full queue');
});

test('changeAdminCredentials: a full hash queue is an error result, not a rejection', async () => {
  const attempts = await Promise.all(
    Array.from({ length: 30 }, () => changeAdminCredentials('admin2', 'passw0rd34'))
  );

  for (const errors of attempts) {
    assert.ok(Array.isArray(errors), 'every attempt must resolve with an error list');
  }
  assert.ok(
    attempts.some((errors) => errors.length === 0),
    'expected at least one rotation to win'
  );

  const busy = attempts.filter(isBusy);
  assert.ok(busy.length > 0, 'expected at least one rotation to be refused by the full queue');

  // The refused rotations wrote nothing, so the account is usable with the
  // credentials every accepted rotation set.
  assert.equal(await verifyAdmin('admin2', 'passw0rd34'), 'ok');
});

test('verifyAdmin: a shed derivation answers busy, not a wrong password', async () => {
  // A wrong password never hits the verification cache, so every call has to
  // derive and the tail of the burst is shed by the queue (one slot, eight
  // waiting). Those answers must be distinguishable, or the login gate would
  // count the relay's own overload against the caller.
  const results = await Promise.all(
    Array.from({ length: 30 }, () => verifyAdmin('admin2', 'wrongpass'))
  );
  assert.ok(results.includes('denied'), 'expected wrong passwords to be denied');
  assert.ok(results.includes('busy'), 'expected shed derivations to be marked busy');
});
