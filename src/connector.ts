import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { Readable, Transform } from 'stream';
import { pipeline } from 'stream/promises';
import { DB_PATH } from './db';
import { log, error } from './log';

// Releases are GitHub tags such as 2026.12.0; anything else is refused before
// it can reach a URL or a file name.
export const VERSION_PATTERN = /^\d{4}\.\d{1,2}\.\d{1,2}$/;
const GITHUB_TIMEOUT_MS = 15_000;
const DOWNLOAD_TIMEOUT_MS = 180_000;
const MAX_BYTES = 200 * 1024 * 1024;
const LATEST_CACHE_MS = 10 * 60_000;
const LATEST_ERROR_CACHE_MS = 60_000;

// Shared with the cloudflared container (Compose mounts the same volume at
// /connector in both). Bare-metal installs fall back to a folder next to the
// database, where nothing consumes it.
export const CONNECTOR_DIR =
  process.env.CONNECTOR_DIR || path.join(path.dirname(DB_PATH), 'connector');
const RELEASES_API = (
  process.env.CONNECTOR_RELEASES_API ??
  'https://api.github.com/repos/cloudflare/cloudflared/releases'
).replace(/\/+$/, '');
const DOWNLOAD_BASE = (
  process.env.CONNECTOR_DOWNLOAD_BASE ??
  'https://github.com/cloudflare/cloudflared/releases/download'
).replace(/\/+$/, '');
const VERSION_FILE = path.join(CONNECTOR_DIR, 'version');
const RUNNING_FILE = path.join(CONNECTOR_DIR, 'running');

const CONNECTOR_ARCH = ((): string => {
  switch (process.arch) {
    case 'x64':
      return 'amd64';
    case 'arm64':
      return 'arm64';
    case 'arm':
      return 'arm';
    case 'ia32':
      return '386';
    default:
      return process.arch;
  }
})();
const ASSET_NAME = `cloudflared-linux-${CONNECTOR_ARCH}`;
const BINARY_PATH = path.join(CONNECTOR_DIR, ASSET_NAME);

export class ConnectorError extends Error {
  constructor(
    readonly status: number,
    message: string
  ) {
    super(message);
  }
}

export interface ConnectorState {
  /** Version the connector container last reported running. */
  running: string | null;
  /** Version installed by the panel, if any (null means the image default). */
  managed: string | null;
  /** Latest cloudflared release on GitHub, when the check succeeded. */
  latest: string | null;
  updateAvailable: boolean;
  error: string | null;
}

interface LatestCheck {
  at: number;
  version: string | null;
  error: string | null;
}

let latestCheck: LatestCheck | null = null;
let installInFlight = false;

function readVersion(file: string): string | null {
  try {
    const value = fs.readFileSync(file, 'utf8').split('\n')[0]?.trim() ?? '';
    return VERSION_PATTERN.test(value) ? value : null;
  } catch {
    return null;
  }
}

// The version the connector last reported starting. It stays useful while the
// status report is stale (for example during a restart).
export function readRunningVersion(): string | null {
  return readVersion(RUNNING_FILE);
}

// The connector runs as the cloudflared image's nonroot uid (65532) and writes
// its running version here, so the directory has to be writable by it.
export function ensureConnectorDir(): void {
  try {
    fs.mkdirSync(CONNECTOR_DIR, { recursive: true });
    fs.chmodSync(CONNECTOR_DIR, 0o777);
  } catch (err) {
    error(`[connector] could not prepare ${CONNECTOR_DIR}:`, err);
  }
}

async function githubJson(url: string): Promise<unknown> {
  let res: Response;
  try {
    res = await fetch(url, {
      headers: { 'User-Agent': 'locapeer-relay', Accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(GITHUB_TIMEOUT_MS),
    });
  } catch (err) {
    error('[connector] GitHub request failed:', err);
    throw new ConnectorError(502, 'Could not reach GitHub.');
  }
  if (res.status === 404) {
    throw new ConnectorError(404, 'That cloudflared release was not found on GitHub.');
  }
  if (!res.ok) throw new ConnectorError(502, `GitHub returned ${res.status}.`);
  try {
    return await res.json();
  } catch {
    throw new ConnectorError(502, 'GitHub returned a response the panel could not read.');
  }
}

async function checkLatest(force: boolean): Promise<LatestCheck> {
  const now = Date.now();
  if (!force && latestCheck) {
    const ttl = latestCheck.error ? LATEST_ERROR_CACHE_MS : LATEST_CACHE_MS;
    if (now - latestCheck.at < ttl) return latestCheck;
  }
  try {
    const body = (await githubJson(`${RELEASES_API}/latest`)) as {
      tag_name?: unknown;
      prerelease?: unknown;
      draft?: unknown;
    };
    const tag = typeof body.tag_name === 'string' ? body.tag_name.replace(/^v/, '') : '';
    if (body.prerelease === true || body.draft === true || !VERSION_PATTERN.test(tag)) {
      throw new Error('unexpected release metadata');
    }
    latestCheck = { at: now, version: tag, error: null };
  } catch (err) {
    if (!(err instanceof ConnectorError)) error('[connector] latest release check failed:', err);
    latestCheck = {
      at: now,
      version: null,
      error: 'Could not check GitHub for the latest cloudflared release.',
    };
  }
  return latestCheck;
}

export async function getConnectorState(refresh = false): Promise<ConnectorState> {
  const check = await checkLatest(refresh);
  const managed = readVersion(VERSION_FILE);
  const running = readRunningVersion();
  const current = running ?? managed;
  return {
    running,
    managed,
    latest: check.version,
    // Only offer an update when something reports what is running. After a
    // reset the panel knows neither the installed nor the running version, and
    // the image's bundled binary may already be the latest release, so
    // offering it would be a pointless reinstall.
    updateAvailable: Boolean(check.version && current && check.version !== current),
    error: check.error,
  };
}

// Finds the Linux asset for this machine's architecture and returns the SHA-256
// digest GitHub publishes for it. A release without a digest is refused: the
// download is only accepted when it can be verified.
async function releaseDigest(tag: string): Promise<string> {
  const body = (await githubJson(`${RELEASES_API}/tags/${encodeURIComponent(tag)}`)) as {
    assets?: unknown;
  };
  const assets = Array.isArray(body.assets) ? body.assets : [];
  for (const entry of assets) {
    if (!entry || typeof entry !== 'object') continue;
    const asset = entry as { name?: unknown; digest?: unknown };
    if (asset.name !== ASSET_NAME) continue;
    if (typeof asset.digest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(asset.digest)) {
      throw new ConnectorError(502, 'GitHub did not publish a checksum for that build.');
    }
    return asset.digest;
  }
  throw new ConnectorError(502, `The ${tag} release has no ${ASSET_NAME} build.`);
}

function writeVersionFile(tag: string): void {
  const tmp = `${VERSION_FILE}.tmp`;
  fs.writeFileSync(tmp, `${tag}\n`, { mode: 0o644 });
  try {
    fs.chownSync(tmp, 65532, 65532);
  } catch {
    // Not running as root (e.g. bare-metal dev): keep the file readable even
    // under a restrictive umask so the connector can still read the version.
    fs.chmodSync(tmp, 0o644);
  }
  fs.renameSync(tmp, VERSION_FILE);
}

async function download(tag: string, digest: string): Promise<void> {
  ensureConnectorDir();
  const tmp = `${BINARY_PATH}.part-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const hash = crypto.createHash('sha256');
  let bytes = 0;
  let res: Response;
  try {
    res = await fetch(`${DOWNLOAD_BASE}/${encodeURIComponent(tag)}/${ASSET_NAME}`, {
      headers: { 'User-Agent': 'locapeer-relay' },
      signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
    });
  } catch (err) {
    error('[connector] download failed:', err);
    throw new ConnectorError(502, 'Could not download the connector from GitHub.');
  }
  if (!res.ok || !res.body) {
    throw new ConnectorError(502, `GitHub returned ${res.status} for the download.`);
  }

  try {
    await pipeline(
      Readable.fromWeb(res.body as never),
      new Transform({
        transform(chunk: Buffer, _encoding, callback) {
          bytes += chunk.length;
          if (bytes > MAX_BYTES) {
            callback(new ConnectorError(502, 'The download was larger than expected.'));
            return;
          }
          hash.update(chunk);
          callback(null, chunk);
        },
      }),
      fs.createWriteStream(tmp, { mode: 0o755 })
    );

    if (`sha256:${hash.digest('hex')}` !== digest) {
      throw new ConnectorError(502, 'The downloaded connector did not match its published checksum.');
    }

    try {
      fs.chownSync(tmp, 65532, 65532);
    } catch {
      // Not running as root: 0755 is enough for the connector to execute it.
    }
    fs.chmodSync(tmp, 0o755);
    fs.renameSync(tmp, BINARY_PATH);
    writeVersionFile(tag);
    log(`[connector] installed cloudflared ${tag} (${ASSET_NAME}, ${bytes} bytes)`);
  } catch (err) {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
      // best-effort cleanup
    }
    if (err instanceof ConnectorError) throw err;
    error('[connector] install failed:', err);
    throw new ConnectorError(502, 'Could not install the connector.');
  }
}

export async function installConnector(version: unknown): Promise<ConnectorState> {
  const tag = typeof version === 'string' ? version.trim() : '';
  if (!VERSION_PATTERN.test(tag)) {
    throw new ConnectorError(400, 'Enter a cloudflared version such as 2026.12.0.');
  }
  if (installInFlight) throw new ConnectorError(409, 'A connector update is already running.');
  installInFlight = true;
  try {
    const digest = await releaseDigest(tag);
    await download(tag, digest);
    return await getConnectorState(false);
  } finally {
    installInFlight = false;
  }
}

// Removes the panel-installed release so the connector falls back to the binary
// baked into its image. A later install downloads it again.
export async function resetConnector(): Promise<ConnectorState> {
  if (installInFlight) throw new ConnectorError(409, 'A connector update is already running.');
  try {
    fs.rmSync(VERSION_FILE, { force: true });
    fs.rmSync(BINARY_PATH, { force: true });
  } catch (err) {
    error('[connector] reset failed:', err);
    throw new ConnectorError(500, 'Could not reset the connector version.');
  }
  return getConnectorState(false);
}
