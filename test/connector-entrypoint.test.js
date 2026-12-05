'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const { TMP_DIR } = require('./helpers');

const ENTRYPOINT = path.join(__dirname, '..', 'cloudflared', 'entrypoint.sh');
const ARCH =
  { x64: 'amd64', arm64: 'arm64', arm: 'arm', ia32: '386' }[process.arch] || process.arch;

// A stand-in for the cloudflared binary: reports its version when asked and
// otherwise logs the run until it is told to stop.
function fakeBinary(file, label, version) {
  fs.writeFileSync(
    file,
    [
      '#!/bin/sh',
      `if [ "$1" = "--version" ]; then echo "cloudflared version ${version} (fake)"; exit 0; fi`,
      `echo "start bin=${label} token=\${TUNNEL_TOKEN:-<unset>}" >> "$LOG"`,
      // cloudflared logs connection failures to stderr; the entrypoint tees
      // them to the container log and keeps the last one for the panel.
      `echo "2026-01-01T00:00:00Z ERR failed to connect to edge: dial tcp 198.41.200.1:7844: i/o timeout" >&2`,
      `trap 'echo "stop bin=${label}" >> "$LOG"; exit 0' TERM INT`,
      'while :; do sleep 0.2; done',
      '',
    ].join('\n'),
    { mode: 0o755 }
  );
  fs.chmodSync(file, 0o755);
}

function sandbox(t) {
  const dir = path.join(
    TMP_DIR,
    `entrypoint-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`
  );
  fs.mkdirSync(path.join(dir, 'connector'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'tunnel.env'), 'TUNNEL_TOKEN=tok-one\n');
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return {
    dir,
    baked: path.join(dir, 'baked'),
    managed: path.join(dir, `connector/cloudflared-linux-${ARCH}`),
    connectorDir: path.join(dir, 'connector'),
    log: path.join(dir, 'log'),
    running: path.join(dir, 'connector/running'),
    versionFile: path.join(dir, 'connector/version'),
  };
}

function startEntrypoint(t, box) {
  const child = spawn('sh', [ENTRYPOINT, 'tunnel', 'run'], {
    env: {
      ...process.env,
      LOG: box.log,
      TUNNEL_ENV_PATH: path.join(box.dir, 'tunnel.env'),
      CLOUDFLARED_BIN: box.baked,
      CONNECTOR_DIR: box.connectorDir,
      TUNNEL_POLL_SECONDS: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout.on('data', (chunk) => (output += chunk));
  child.stderr.on('data', (chunk) => (output += chunk));
  t.after(() => {
    if (child.exitCode === null) child.kill('SIGKILL');
  });
  return {
    child,
    output: () => output,
    log: () => (fs.existsSync(box.log) ? fs.readFileSync(box.log, 'utf8') : ''),
    starts: (label) => {
      const text = fs.existsSync(box.log) ? fs.readFileSync(box.log, 'utf8') : '';
      return text.split('\n').filter((line) => line.startsWith(`start bin=${label} `)).length;
    },
    running: () =>
      fs.existsSync(box.running) ? fs.readFileSync(box.running, 'utf8').trim() : null,
  };
}

async function waitFor(predicate, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  return predicate();
}

async function stop(run) {
  run.child.kill('SIGTERM');
  const code = await new Promise((resolve) => run.child.once('exit', resolve));
  return code;
}

test('connector entrypoint: a newer installed release runs instead of the bundled one', async (t) => {
  const box = sandbox(t);
  fakeBinary(box.baked, 'baked', '2026.12.0');
  fakeBinary(box.managed, 'installed', '2099.1.2');
  fs.writeFileSync(box.versionFile, '2099.1.2\n');

  const run = startEntrypoint(t, box);
  assert.equal(await waitFor(() => run.starts('installed') === 1), true, run.output());
  assert.equal(await waitFor(() => run.running() === '2099.1.2'), true, 'reports the installed version');
  assert.equal(run.starts('baked'), 0, 'the bundled binary must not start first');
  assert.match(run.output(), /\[entrypoint\] starting cloudflared 2099\.1\.2/, 'names the version it runs');
  assert.equal(await stop(run), 0, 'SIGTERM exits cleanly');
});

test('connector entrypoint: an image bump to a newer bundled binary wins over an installed release', async (t) => {
  const box = sandbox(t);
  // The panel installed 2099.1.2 earlier; the image has since moved past it.
  fakeBinary(box.baked, 'image-2100', '2100.1.0');
  fakeBinary(box.managed, 'stale-installed', '2099.1.2');
  fs.writeFileSync(box.versionFile, '2099.1.2\n');

  const run = startEntrypoint(t, box);
  assert.equal(await waitFor(() => run.starts('image-2100') === 1), true, run.output());
  assert.equal(await waitFor(() => run.running() === '2100.1.0'), true, 'reports the bundled version');
  // Give the poller time to prove it does not switch to the older release.
  await new Promise((resolve) => setTimeout(resolve, 2500));
  assert.equal(run.starts('stale-installed'), 0, 'an older installed release must not run');
  assert.equal(await stop(run), 0, 'SIGTERM exits cleanly');
});

test('connector entrypoint: removing the installed release falls back to the bundled binary', async (t) => {
  const box = sandbox(t);
  fakeBinary(box.baked, 'baked', '2026.12.0');
  fakeBinary(box.managed, 'installed', '2099.1.2');
  fs.writeFileSync(box.versionFile, '2099.1.2\n');

  const run = startEntrypoint(t, box);
  assert.equal(await waitFor(() => run.starts('installed') === 1), true, run.output());

  fs.rmSync(box.versionFile);
  assert.equal(await waitFor(() => run.starts('baked') === 1), true, run.output());
  assert.match(
    run.output(),
    /restarting cloudflared 2026\.12\.0/,
    'the restart line names the version it switches to'
  );
  assert.equal(await waitFor(() => run.running() === '2026.12.0'), true, 'reports the bundled version');
  assert.equal(await stop(run), 0, 'SIGTERM exits cleanly');
});

test('connector entrypoint: reports the running version and its last error to the panel', async (t) => {
  const box = sandbox(t);
  fakeBinary(box.baked, 'baked', '2026.12.0');
  const run = startEntrypoint(t, box);
  const statusFile = path.join(box.connectorDir, 'tunnel-status');

  let text = '';
  assert.equal(
    await waitFor(() => {
      text = fs.existsSync(statusFile) ? fs.readFileSync(statusFile, 'utf8') : '';
      return (
        /^version=2026\.12\.0$/m.test(text) && /^error=.*failed to connect to edge/m.test(text)
      );
    }),
    true,
    text || run.output()
  );
  assert.match(text, /^pid=\d+$/m, 'reports the connector process');
  assert.match(text, /^updated=\d+$/m, 'reports when the status was written');
  assert.match(text, /^error_at=[1-9]\d*$/m, 'reports when the error happened');
  // Tailing stderr must not swallow it from the container log.
  assert.match(run.output(), /failed to connect to edge/, 'the log line still reaches the log');
  assert.equal(await stop(run), 0, 'SIGTERM exits cleanly');
});
