'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { createHash, randomBytes } = require('node:crypto');
const WebSocket = require('ws');
const { schnorr } = require('@noble/curves/secp256k1.js');
const { hexToBytes } = require('@noble/curves/utils.js');

const PORT = parseInt(process.env.TEST_PORT ?? '7899', 10);
const DIST_INDEX = path.join(__dirname, '..', 'dist', 'index.js');
const TMP_DIR = path.join(__dirname, '.tmp');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeEvent({ content = 'hello world', tags = [], kind = 1, priv, createdAt } = {}) {
  const key = priv || randomBytes(32);
  const pubkey = Buffer.from(schnorr.getPublicKey(key)).toString('hex');
  const created_at = createdAt ?? Math.floor(Date.now() / 1000);
  const id = createHash('sha256')
    .update(JSON.stringify([0, pubkey, created_at, kind, tags, content]))
    .digest('hex');
  let sigRaw = schnorr.sign(hexToBytes(id), key);
  if (typeof sigRaw.toCompactRawBytes === 'function') sigRaw = sigRaw.toCompactRawBytes();
  const sig = Buffer.from(sigRaw).toString('hex');
  return { id, pubkey, created_at, kind, tags, content, sig };
}

async function killRelay(relay) {
  if (relay.child.exitCode === null) {
    relay.child.kill();
    const exited = await new Promise((resolve) => {
      relay.child.once('exit', () => resolve(true));
      setTimeout(() => resolve(false), 2000); // safety timeout
    });
    if (!exited && relay.child.exitCode === null) {
      // A stream paused behind a non-reading client holds a drain timer that
      // can delay the graceful exit past the timeout. Left alone, the process
      // keeps the port and database open and poisons the next test.
      relay.child.kill('SIGKILL');
      await new Promise((resolve) => {
        relay.child.once('exit', resolve);
        setTimeout(resolve, 2000);
      });
    }
  }
  if (relay.keepDbFiles) return; // caller wants the database to survive
  for (const file of [
    relay.dbPath,
    relay.dbPath + '-wal',
    relay.dbPath + '-shm',
    path.join(path.dirname(relay.dbPath), 'tunnel.env'),
  ]) {
    try {
      fs.rmSync(file, { force: true });
    } catch {
      // best-effort cleanup
    }
  }
}

async function startRelay(extraEnv = {}, opts = {}) {
  fs.mkdirSync(TMP_DIR, { recursive: true });
  const dbPath = opts.dbPath ?? path.join(TMP_DIR, `test-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.db`);
  const child = spawn(process.execPath, [DIST_INDEX], {
    env: { ...process.env, PORT: String(opts.port ?? PORT), DB_PATH: dbPath, ...extraEnv },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const relay = {
    child,
    dbPath,
    keepDbFiles: !!opts.keepDbFiles,
    alive: () => child.exitCode === null,
    // The relay's own diagnostics: a lease or IP-rate error, or a crash, leaves
    // no trace in a test's assertions unless it is kept here. Capped so a chatty
    // relay cannot grow the test process without bound.
    stderr: '',
  };
  relay.kill = () => killRelay(relay);
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => {
    relay.stderr = (relay.stderr + chunk).slice(-4000);
  });

  // Wait until the server accepts connections.
  await new Promise((resolve, reject) => {
    const poll = setInterval(() => {
      const probe = new WebSocket(`ws://127.0.0.1:${opts.port ?? PORT}`);
      probe.on('open', () => {
        clearInterval(poll);
        // Wait for the server to process our close so readiness implies the
        // probe no longer holds a connection slot, lease, or rate token.
        probe.on('close', resolve);
        probe.close();
      });
      probe.on('error', () => {});
    }, 100);
    child.once('exit', (code) => {
      clearInterval(poll);
      const tail = relay.stderr.trim();
      reject(new Error(`relay exited early with code ${code}${tail ? `\n${tail}` : ''}`));
    });
    setTimeout(() => {
      clearInterval(poll);
      reject(new Error('relay did not start within 5s'));
    }, 5000);
  });

  return relay;
}

function connect(port = PORT, headers = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}`, { headers });
    const messages = [];
    ws.on('message', (buf) => messages.push(JSON.parse(buf.toString())));
    ws.on('open', () => resolve({ ws, messages }));
    ws.on('error', reject);
  });
}

// Keep trying to connect until the relay accepts us (welcome NOTICE), for
// cases where a slot must first free up asynchronously.
async function connectUntilWelcome(port, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  // A relay refuses a connection after accepting the socket, with a NOTICE
  // saying why (max connections, per-IP cap, connection rate). Keeping the last
  // one turns "never accepted a connection" into the actual reason.
  let refusal = null;
  while (Date.now() < deadline) {
    const c = await connect(port);
    const welcome = await waitFor(() => c.messages.some((m) => m[0] === 'NOTICE' && m[1].includes('welcome')), 300);
    if (welcome) return c;
    for (const m of c.messages) if (m[0] === 'NOTICE') refusal = m[1];
    c.ws.close();
    await wait(100);
  }
  throw new Error(
    `relay on port ${port} never accepted a connection${refusal ? ` (relay said: ${refusal})` : ''}`
  );
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(predicate, timeoutMs = 3000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (predicate()) return true;
    await wait(25);
  }
  return predicate();
}

function noticesOf(messages) {
  return messages.filter((m) => m[0] === 'NOTICE').map((m) => m[1]);
}

// Resolves with 'open' or the HTTP status the relay refused the upgrade with.
function upgradeOutcome(headers = {}) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}`, { headers });
    ws.on('open', () => { ws.close(); resolve('open'); });
    ws.on('unexpected-response', (_req, res) => resolve(res.statusCode));
    ws.on('error', () => {});
  });
}

module.exports = {
  PORT,
  DIST_INDEX,
  TMP_DIR,
  makeEvent,
  startRelay,
  connect,
  connectUntilWelcome,
  wait,
  waitFor,
  noticesOf,
  upgradeOutcome,
};
