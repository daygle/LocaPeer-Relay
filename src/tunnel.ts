import fs from 'fs';
import path from 'path';
import { DB_PATH } from './db';
import { settings } from './settings';

// A saved token only means "someone wants a tunnel". Whether the connector is
// running and whether the tunnel is actually connected are different questions,
// and they are the ones an operator needs answered. The connector container
// reports its own liveness, version and last error into the shared volume, and
// cloudflared's metrics listener answers the connection question through /ready.
const CONNECTOR_DIR =
  process.env.CONNECTOR_DIR || path.join(path.dirname(DB_PATH), 'connector');
const STATUS_FILE = path.join(CONNECTOR_DIR, 'tunnel-status');
const RUNNING_FILE = path.join(CONNECTOR_DIR, 'running');
// Compose starts cloudflared with `--metrics 0.0.0.0:20241` on the internal
// network and never publishes the port on the host.
const METRICS_URL = (
  process.env.TUNNEL_METRICS_URL?.trim() || 'http://cloudflared:20241'
).replace(/\/+$/, '');
const POLL_MS = readInt(process.env.TUNNEL_HEALTH_INTERVAL_MS, 5000, 200, 60_000);
// The entrypoint rewrites the status file every couple of seconds; a file that
// stops changing means the connector is no longer running, even if the volume
// still holds the last one it wrote.
const STATUS_MAX_AGE_MS = readInt(process.env.TUNNEL_STATUS_MAX_AGE_MS, 15_000, 1000, 600_000);
const PROBE_TIMEOUT_MS = 1500;
const MAX_TEXT = 300;
const VERSION_PATTERN = /^\d{4}\.\d{1,2}\.\d{1,2}$/;

export type TunnelState =
  | 'not_configured'
  | 'starting'
  | 'connected'
  | 'disconnected'
  | 'unreachable';

export interface TunnelStatus {
  /** A token is saved, so a tunnel is expected. */
  configured: boolean;
  /** cloudflared's /ready endpoint reports the tunnel connected. */
  connected: boolean;
  /** Kept for older clients: healthy now means connected, not merely configured. */
  healthy: boolean;
  state: TunnelState;
  /** Version of the cloudflared binary the connector reports running. */
  version: string | null;
  /** Why the tunnel is not connected, when that is known. */
  reason: string | null;
  /** Last error the connector logged, with when it happened. */
  lastError: string | null;
  lastErrorAt: number | null;
  /** When this snapshot was taken (epoch ms). */
  checkedAt: number | null;
}

function readInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  const value = Number(raw);
  if (!Number.isInteger(value)) return fallback;
  return Math.min(max, Math.max(min, value));
}

function cleanText(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const text = value
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .trim()
    .slice(0, MAX_TEXT);
  return text || null;
}

function snapshot(
  fields: Omit<TunnelStatus, 'healthy' | 'checkedAt'>,
  checkedAt: number
): TunnelStatus {
  return { ...fields, healthy: fields.connected, checkedAt };
}

let current: TunnelStatus = {
  configured: false,
  connected: false,
  healthy: false,
  state: 'starting',
  version: null,
  reason: null,
  lastError: null,
  lastErrorAt: null,
  checkedAt: null,
};
let timer: NodeJS.Timeout | null = null;
let probing = false;

export function getTunnelStatus(): TunnelStatus {
  return current;
}

export function startTunnelMonitor(): void {
  if (timer) return;
  void refresh();
  timer = setInterval(() => void refresh(), POLL_MS);
  timer.unref();
}

async function refresh(): Promise<void> {
  if (probing) return;
  probing = true;
  try {
    current = await readSnapshot();
  } catch {
    // Keep the previous snapshot rather than flapping to an error state.
  } finally {
    probing = false;
  }
}

// The panel rewrites tunnel.env with an empty value when the token is cleared,
// so that explicit empty assignment has to win over a connector report that is
// still fresh from the run it is about to end. Without a token file the token
// may live in the connector container's environment, which the relay cannot
// see, so a running connector is then taken as configured.
type TokenState = 'set' | 'cleared' | 'unknown';

function tokenState(): TokenState {
  if (settings.getString('TUNNEL_TOKEN')) return 'set';
  try {
    const content = fs.readFileSync(settings.tunnelEnvPath, 'utf8');
    if (/^TUNNEL_TOKEN=.+$/m.test(content)) return 'set';
    if (/^TUNNEL_TOKEN=\r?$/m.test(content)) return 'cleared';
  } catch {
    // No file yet; the connector may still be using its environment token.
  }
  return 'unknown';
}

interface ConnectorReport {
  version: string | null;
  lastError: string | null;
  lastErrorAt: number | null;
}

// The entrypoint writes a line-based file (`version=`, `pid=`, `updated=`,
// `error=`, `error_at=`) rather than JSON, so the shell side needs no escaping.
function readConnectorReport(now: number): ConnectorReport | null {
  let text: string;
  try {
    text = fs.readFileSync(STATUS_FILE, 'utf8');
  } catch {
    return null;
  }
  const fields = new Map<string, string>();
  for (const line of text.split('\n')) {
    const at = line.indexOf('=');
    if (at > 0) fields.set(line.slice(0, at), line.slice(at + 1));
  }
  const updated = Number(fields.get('updated') ?? '');
  if (!Number.isFinite(updated) || updated <= 0) return null;
  // Allow a little clock skew between the containers, but not a stale report.
  if (Math.abs(now - updated * 1000) > STATUS_MAX_AGE_MS) return null;
  const version = (fields.get('version') ?? '').trim();
  const errorAt = Number(fields.get('error_at') ?? '');
  return {
    version: VERSION_PATTERN.test(version) ? version : null,
    lastError: cleanText(fields.get('error')),
    lastErrorAt: Number.isFinite(errorAt) && errorAt > 0 ? errorAt * 1000 : null,
  };
}

// The connector also records the version it last started, which stays useful
// when the status file is stale (for example during a restart).
function readRunningVersion(): string | null {
  try {
    const value = fs.readFileSync(RUNNING_FILE, 'utf8').split('\n')[0]?.trim() ?? '';
    return VERSION_PATTERN.test(value) ? value : null;
  } catch {
    return null;
  }
}

type Readiness =
  | { kind: 'ready' }
  | { kind: 'not_ready'; detail: string | null }
  | { kind: 'unreachable' };

async function probeReady(): Promise<Readiness> {
  let res: Response;
  try {
    res = await fetch(`${METRICS_URL}/ready`, {
      headers: { 'User-Agent': 'locapeer-relay' },
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
  } catch {
    return { kind: 'unreachable' };
  }
  if (res.ok) {
    // Drain the body so the connection is released.
    await res.arrayBuffer().catch(() => {});
    return { kind: 'ready' };
  }
  const detail = cleanText(await res.text().catch(() => ''));
  return { kind: 'not_ready', detail: detail ?? `readiness endpoint returned HTTP ${res.status}` };
}

async function readSnapshot(): Promise<TunnelStatus> {
  const now = Date.now();
  const report = readConnectorReport(now);
  const token = tokenState();
  const configured = token === 'set' || (token === 'unknown' && report !== null);
  if (!configured) {
    return snapshot(
      {
        configured: false,
        connected: false,
        state: 'not_configured',
        version: readRunningVersion(),
        reason: null,
        lastError: null,
        lastErrorAt: null,
      },
      now
    );
  }

  const readiness = await probeReady();
  const version = report?.version ?? readRunningVersion();
  const lastError = report?.lastError ?? null;
  const lastErrorAt = report?.lastErrorAt ?? null;

  if (readiness.kind === 'ready') {
    return snapshot(
      {
        configured: true,
        connected: true,
        state: 'connected',
        version,
        reason: null,
        lastError,
        lastErrorAt,
      },
      now
    );
  }

  if (readiness.kind === 'not_ready') {
    return snapshot(
      {
        configured: true,
        connected: false,
        state: 'disconnected',
        version,
        reason: readiness.detail
          ? `The connector is not ready: ${readiness.detail}`
          : 'The connector is running but the tunnel is not ready.',
        lastError,
        lastErrorAt,
      },
      now
    );
  }

  // The readiness endpoint did not answer. A fresh status file still proves the
  // process is alive, so distinguish "running but not answering" from "not
  // running at all" instead of calling both of them disconnected.
  const running = report !== null;
  return snapshot(
    {
      configured: true,
      connected: false,
      state: running ? 'disconnected' : 'unreachable',
      version,
      reason: running
        ? 'The connector is running but its readiness endpoint did not answer.'
        : 'The connector container is not running, or its metrics endpoint is unreachable.',
      lastError,
      lastErrorAt,
    },
    now
  );
}
