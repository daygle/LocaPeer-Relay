'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { createHash } = require('node:crypto');

const { TMP_DIR, startRelay } = require('./helpers');
const { nextAdminPort, adminFetch, adminAuth, setupAdmin } = require('./admin-helpers');

const TEST_VERSION = '2099.1.2';
const ARCH =
  { x64: 'amd64', arm64: 'arm64', arm: 'arm', ia32: '386' }[process.arch] || process.arch;
const ASSET = `cloudflared-linux-${ARCH}`;

// Stands in for GitHub: the latest release, the release metadata with the asset
// digest, and the download itself (optionally tampered with, or held back until
// the `hold` promise resolves).
function fakeGitHub({ tamper = false, hold } = {}) {
  const body = Buffer.from(`#!/bin/sh\necho "cloudflared version ${TEST_VERSION} (fake)"\n`);
  const digest = 'sha256:' + createHash('sha256').update(body).digest('hex');
  const server = http.createServer(async (req, res) => {
    const url = (req.url || '/').split('?')[0];
    if (url === '/releases/latest') {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ tag_name: TEST_VERSION, prerelease: false, draft: false }));
      return;
    }
    if (url === `/releases/tags/${TEST_VERSION}`) {
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          assets: [
            { name: ASSET, size: body.length, digest },
            { name: 'cloudflared-linux-amd64.deb', size: 1, digest },
          ],
        })
      );
      return;
    }
    if (url === `/download/${TEST_VERSION}/${ASSET}`) {
      server.emit('download');
      await hold;
      res.setHeader('Content-Type', 'application/octet-stream');
      res.end(tamper ? Buffer.concat([body, Buffer.from('# tampered\n')]) : body);
      return;
    }
    res.statusCode = 404;
    res.end('{}');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, base: `http://127.0.0.1:${server.address().port}`, body, digest });
    });
  });
}

async function connectorRelay(t, { tamper = false, hold, ...extra } = {}) {
  const adminPort = nextAdminPort();
  const github = await fakeGitHub({ tamper, hold });
  const dir = path.join(TMP_DIR, `connector-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  const relay = await startRelay({
    ADMIN_PORT: String(adminPort),
    CONNECTOR_DIR: dir,
    CONNECTOR_RELEASES_API: github.base + '/releases',
    CONNECTOR_DOWNLOAD_BASE: github.base + '/download',
    ...extra,
  });
  t.after(async () => {
    await relay.kill();
    fs.rmSync(dir, { recursive: true, force: true });
    await new Promise((resolve) => github.server.close(resolve));
  });
  await setupAdmin(adminPort);
  return { adminPort, dir, github };
}

test('admin API: connector update checks GitHub, verifies the download and reports it', async (t) => {
  const { adminPort, dir, github } = await connectorRelay(t);
  const headers = { Authorization: adminAuth() };

  const before = await adminFetch(adminPort, '/api/connector', { headers });
  assert.equal(before.res.status, 200);
  assert.equal(before.body.latest, TEST_VERSION, 'expected the latest release from GitHub');
  assert.equal(before.body.managed, null, 'nothing installed yet');
  assert.equal(before.body.running, null, 'the fake connector reports nothing');
  // Nothing reports a version, so there is nothing to compare the latest
  // release with: the image's bundled binary may already be it.
  assert.equal(before.body.updateAvailable, false, 'no update is offered without a current version');
  assert.equal(typeof before.body.tunnel.state, 'string', 'the tunnel state explains the missing report');

  const installed = await adminFetch(adminPort, '/api/connector', {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ version: TEST_VERSION }),
  });
  assert.equal(installed.res.status, 200, `install failed: ${JSON.stringify(installed.body)}`);
  assert.equal(installed.body.managed, TEST_VERSION);
  assert.equal(installed.body.latest, TEST_VERSION);
  assert.equal(installed.body.updateAvailable, false, 'the installed release is the latest');

  const versionFile = path.join(dir, 'version');
  assert.equal(fs.readFileSync(versionFile, 'utf8').trim(), TEST_VERSION);
  const binary = path.join(dir, ASSET);
  assert.equal(fs.readFileSync(binary).equals(github.body), true, 'the asset was written verbatim');
  assert.ok(fs.statSync(binary).mode & 0o111, 'the binary is executable');

  // The connector container reports what it is running; the panel prefers that
  // over the installed version.
  fs.writeFileSync(path.join(dir, 'running'), '2098.1.1\n');
  const running = await adminFetch(adminPort, '/api/connector', { headers });
  assert.equal(running.body.running, '2098.1.1');
  assert.equal(running.body.updateAvailable, true, 'an older running connector can be updated');

  const reset = await adminFetch(adminPort, '/api/connector', { method: 'DELETE', headers });
  assert.equal(reset.res.status, 200);
  assert.equal(reset.body.managed, null);
  assert.equal(fs.existsSync(versionFile), false, 'reset removes the installed version marker');
  assert.equal(fs.existsSync(binary), false, 'reset removes the downloaded release too');

  // The "Use Image Default" case: with no report left, the panel must not offer
  // to install the release the image may already contain.
  fs.rmSync(path.join(dir, 'running'));
  const cleared = await adminFetch(adminPort, '/api/connector', { headers });
  assert.equal(cleared.body.running, null);
  assert.equal(cleared.body.updateAvailable, false);
});

test('admin API: connector update refuses bad versions and checksum mismatches', async (t) => {
  const { adminPort, dir } = await connectorRelay(t, { tamper: true });
  const headers = { Authorization: adminAuth(), 'Content-Type': 'application/json' };

  for (const version of ['../etc/passwd', 'latest', '2026.12', 42]) {
    const res = await adminFetch(adminPort, '/api/connector', {
      method: 'POST',
      headers,
      body: JSON.stringify({ version }),
    });
    assert.equal(res.res.status, 400, `expected ${JSON.stringify(version)} to be refused`);
    assert.equal(fs.existsSync(path.join(dir, 'version')), false);
  }

  // The fake GitHub serves a tampered body under the published digest.
  const mismatch = await adminFetch(adminPort, '/api/connector', {
    method: 'POST',
    headers,
    body: JSON.stringify({ version: TEST_VERSION }),
  });
  assert.equal(mismatch.res.status, 502);
  assert.match(mismatch.body.error, /checksum/i);
  assert.equal(fs.existsSync(path.join(dir, 'version')), false, 'a bad download is not activated');
  const leftovers = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.includes('.part-')) : [];
  assert.deepEqual(leftovers, [], 'partial downloads are cleaned up');
});

test('admin API: the connector cannot be reset while an update is running', async (t) => {
  let release;
  const hold = new Promise((resolve) => (release = resolve));
  const { adminPort, dir, github } = await connectorRelay(t, { hold });
  t.after(() => release()); // a failed assertion must not leave the download hanging
  const headers = { Authorization: adminAuth(), 'Content-Type': 'application/json' };
  const reset = () => adminFetch(adminPort, '/api/connector', { method: 'DELETE', headers });

  const downloading = new Promise((resolve) => github.server.once('download', resolve));
  const install = adminFetch(adminPort, '/api/connector', {
    method: 'POST',
    headers,
    body: JSON.stringify({ version: TEST_VERSION }),
  });
  await downloading;

  const refused = await reset();
  assert.equal(refused.res.status, 409);
  assert.match(refused.body.error, /already running/i);

  // The update finishes as if nothing happened, and then a reset works.
  release();
  const installed = await install;
  assert.equal(installed.res.status, 200, `install failed: ${JSON.stringify(installed.body)}`);
  assert.equal(fs.readFileSync(path.join(dir, 'version'), 'utf8').trim(), TEST_VERSION);
  assert.equal((await reset()).res.status, 200);
  assert.equal(fs.existsSync(path.join(dir, 'version')), false);
});
