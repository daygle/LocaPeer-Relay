'use strict';

const assert = require('node:assert/strict');

// Each relay process gets its own admin port so parallel relay instances
// (e.g. the cross-process tests) never fight over a fixed port.
let adminPortCounter = 8100;
const nextAdminPort = () => adminPortCounter++;

async function adminFetch(port, pathname, opts = {}) {
  const res = await fetch(`http://127.0.0.1:${port}${pathname}`, opts);
  const body = await res.json().catch(() => ({}));
  return { res, body };
}

const ADMIN_USER = 'admin';
const ADMIN_PASS = 'passw0rd';
const adminAuth = () => 'Basic ' + Buffer.from(`${ADMIN_USER}:${ADMIN_PASS}`).toString('base64');

// First-run setup: create the admin account, which unlocks the panel API.
async function setupAdmin(port) {
  const res = await fetch(`http://127.0.0.1:${port}/api/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: ADMIN_USER, password: ADMIN_PASS }),
  });
  assert.equal(res.status, 200, 'expected admin setup to succeed');
}


module.exports = { nextAdminPort, adminFetch, ADMIN_USER, ADMIN_PASS, adminAuth, setupAdmin };
