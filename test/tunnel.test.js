'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const { TMP_DIR, startRelay, wait } = require('./helpers');
const { nextAdminPort, adminFetch } = require('./admin-helpers');

// A stand-in for cloudflared's metrics server: /ready answers 200 only while
// the "tunnel" is connected, which is what the panel must trust.
function metricsServer(t) {
  const state = { ready: true, requests: 0 };
  const server = http.createServer((req, res) => {
    state.requests++;
    if (req.url === '/ready' && state.ready) {
      res.writeHead(200);
      res.end('OK');
      return;
    }
    res.writeHead(503, { 'Content-Type': 'text/plain' });
    res.end('no active connections to the edge');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      t.after(() => new Promise((done) => server.close(done)));
      resolve({
        state,
        url: `http://127.0.0.1:${server.address().port}`,
      });
    });
  });
}

function sandbox(t) {
  const dir = path.join(
    TMP_DIR,
    `tunnel-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`
  );
  fs.mkdirSync(dir, { recursive: true });
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// The format cloudflared/entrypoint.sh writes; written by hand here so the
// relay side can be tested without the container.
function writeStatus(dir, { version = '2099.1.2', updated, error = '', errorAt = 0 } = {}) {
  const now = updated ?? Math.floor(Date.now() / 1000);
  fs.writeFileSync(
    path.join(dir, 'tunnel-status'),
    [
      `version=${version}`,
      'pid=4242',
      `started=${now}`,
      `updated=${now}`,
      `error_at=${errorAt}`,
      `error=${error}`,
      '',
    ].join('\n')
  );
}

async function startTunnelRelay(t, { dir, metricsUrl, token = true }) {
  const adminPort = nextAdminPort();
  const envPath = path.join(dir, 'tunnel.env');
  if (token) fs.writeFileSync(envPath, 'TUNNEL_TOKEN=tok-health\n');
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    CONNECTOR_DIR: dir,
    TUNNEL_ENV_PATH: envPath,
    TUNNEL_METRICS_URL: metricsUrl,
    TUNNEL_HEALTH_INTERVAL_MS: '150',
    // Keep the report fresh for the whole test; staleness has its own case.
    TUNNEL_STATUS_MAX_AGE_MS: '60000',
  });
  t.after(() => relay.kill());
  return { relay, adminPort };
}

async function tunnelOf(adminPort) {
  const { body } = await adminFetch(adminPort, '/api/health');
  return body.tunnel;
}

async function waitForTunnel(adminPort, predicate, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < deadline) {
    last = await tunnelOf(adminPort);
    if (last && predicate(last)) return last;
    await wait(50);
  }
  assert.fail(`tunnel status never matched; last was ${JSON.stringify(last)}`);
}

async function closedPort() {
  const server = http.createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

test('tunnel health: a ready connector reports connected, its version and its last error', async (t) => {
  const dir = sandbox(t);
  const fake = await metricsServer(t);
  writeStatus(dir, {
    error: 'failed to connect to edge: dial tcp 198.41.200.1:7844: i/o timeout',
    errorAt: Math.floor(Date.now() / 1000) - 30,
  });
  const { adminPort } = await startTunnelRelay(t, { dir, metricsUrl: fake.url });

  const tunnel = await waitForTunnel(adminPort, (s) => s.state === 'connected');
  assert.equal(tunnel.configured, true, 'the saved token means a tunnel is expected');
  assert.equal(tunnel.connected, true, '/ready answered, so the tunnel is connected');
  assert.equal(tunnel.healthy, true, 'healthy now means connected, not merely configured');
  assert.equal(tunnel.version, '2099.1.2');
  assert.match(tunnel.lastError, /failed to connect to edge/);
  assert.ok(tunnel.lastErrorAt > 0, 'the error keeps when it happened');
  assert.equal(tunnel.reason, null);

  const text = await (await fetch(`http://127.0.0.1:${adminPort}/metrics`)).text();
  assert.match(text, /^relay_tunnel_configured 1$/m);
  assert.match(text, /^relay_tunnel_connected 1$/m);
  assert.match(text, /^relay_tunnel_info\{version="2099\.1\.2"\} 1$/m);
  assert.match(text, /^relay_tunnel_last_error_timestamp_seconds [1-9]\d*$/m);

  // Clearing the token must win over the still-fresh report from the connector
  // that is about to restart without it.
  fs.writeFileSync(path.join(dir, 'tunnel.env'), 'TUNNEL_TOKEN=\n');
  const cleared = await waitForTunnel(adminPort, (s) => s.state === 'not_configured');
  assert.equal(cleared.configured, false);
});

test('tunnel health: a connector that is not ready is disconnected, and recovers', async (t) => {
  const dir = sandbox(t);
  const fake = await metricsServer(t);
  writeStatus(dir);
  const { adminPort } = await startTunnelRelay(t, { dir, metricsUrl: fake.url });
  await waitForTunnel(adminPort, (s) => s.state === 'connected');

  fake.state.ready = false;
  const down = await waitForTunnel(adminPort, (s) => s.state === 'disconnected');
  assert.equal(down.connected, false);
  assert.equal(down.healthy, false);
  assert.equal(down.configured, true, 'the token is still saved');
  assert.equal(down.version, '2099.1.2', 'the version stays readable while disconnected');
  assert.match(down.reason, /not ready/);

  const metrics = await (await fetch(`http://127.0.0.1:${adminPort}/metrics`)).text();
  assert.match(metrics, /^relay_tunnel_connected 0$/m);

  fake.state.ready = true;
  await waitForTunnel(adminPort, (s) => s.state === 'connected');
});

test('tunnel health: no answer and a stale report means the connector is not running', async (t) => {
  const dir = sandbox(t);
  // The volume still holds a report from an earlier run; it must not be read as
  // "running" once it stops being updated.
  writeStatus(dir, { updated: Math.floor(Date.now() / 1000) - 3600 });
  const port = await closedPort();
  const { adminPort } = await startTunnelRelay(t, {
    dir,
    metricsUrl: `http://127.0.0.1:${port}`,
  });

  const tunnel = await waitForTunnel(adminPort, (s) => s.state === 'unreachable');
  assert.equal(tunnel.connected, false);
  assert.equal(tunnel.healthy, false);
  assert.equal(tunnel.configured, true);
  assert.match(tunnel.reason, /not running/);
});

test('tunnel health: without a token nothing is probed and the state is not configured', async (t) => {
  const dir = sandbox(t);
  const fake = await metricsServer(t);
  const { adminPort } = await startTunnelRelay(t, {
    dir,
    metricsUrl: fake.url,
    token: false,
  });

  const tunnel = await waitForTunnel(adminPort, (s) => s.state === 'not_configured');
  assert.equal(tunnel.connected, false);
  await wait(500);
  assert.equal(fake.state.requests, 0, 'no token means no connector to probe');
});
