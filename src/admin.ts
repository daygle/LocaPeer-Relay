import http from 'http';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { settings, SETTING_DEFS } from './settings';
import { countEvents, getDbSizeBytes, getDbSpaceStats, getReclaimedBytes, countLiveConnections, countLiveConnectionsByIp, getSharedMaxConnections, getOtherProcessStats, auditLog, getAuditLog, countAuditLog, AUDIT_RETENTION_ROWS, listActiveBans, countActiveBans, unbanIp } from './db';
import { getMaxConnectionsSeen, getBufferedSendBytes, getRetainedReqBytes, PROCESS_ID, RELAY_VERSION, relayEvents } from './relay';
import { isAdminConfigured, adminCredentialsStamp, createAdminAccount, changeAdminCredentials, verifyAdmin } from './auth';
import { getRecentIssues, log, error } from './log';
import { ConnectorError, ensureConnectorDir, getConnectorState, installConnector, resetConnector, type ConnectorState } from './connector';
import { getTunnelStatus, startTunnelMonitor, type TunnelStatus } from './tunnel';

// The admin panel is meant to be reachable only from your internal network:
// publish this port on the host (compose does this) and do NOT route it
// through the tunnel or a public reverse proxy.
const ADMIN_HOST = process.env.ADMIN_HOST ?? '0.0.0.0';
const ADMIN_PORT_RAW = process.env.ADMIN_PORT ?? '8080';
const ADMIN_PORT = Number(ADMIN_PORT_RAW);
const INDEX_HTML_PATH = path.join(__dirname, '..', 'admin', 'index.html');
const FAVICON_PATH = path.join(__dirname, '..', 'admin', 'favicon.svg');

// Server-Sent Events clients for live stats. The relay emits 'stats' on
// connection open/close and event save; we push a fresh frame to every
// subscriber, plus a keepalive comment so idle connections survive NATs. Each
// entry records the credential stamp it was authorised with; a stream whose
// stamp no longer matches is closed, even when the credentials were rotated
// by another relay process sharing the database.
const sseClients = new Map<http.ServerResponse, string>();
const STARTED_AT = Date.now();
const SSE_HEARTBEAT_MS = 30_000;
// Minimum spacing between stats frames. Every stored event emits 'stats', and
// building a frame runs a COUNT(*) over the events table, so bursts are
// coalesced into at most one push per interval while the panel is open.
const STATS_BROADCAST_INTERVAL_MS = 250;

// Brute-force protection: track failed admin logins per IP and lock out an
// address that exceeds the threshold for a cooldown period.
const LOGIN_MAX_FAILURES = 5;
const LOGIN_WINDOW_MS = 10 * 60_000;
const LOGIN_LOCKOUT_MS = 15 * 60_000;

interface LoginAttempts {
  count: number;
  first: number;
  lockedUntil: number;
}

const loginFailures = new Map<string, LoginAttempts>();

// A successful login is recorded at most once per address per window: the panel
// sends Basic auth on every request, so logging each authenticated call would
// fill the audit table with duplicate "logins" and push out real events.
const LOGIN_SUCCESS_AUDIT_INTERVAL_MS = 5 * 60_000;
const lastLoginAudit = new Map<string, number>();

function auditLoginSuccess(ip: string, username: string, now: number): void {
  if (now - (lastLoginAudit.get(ip) ?? 0) < LOGIN_SUCCESS_AUDIT_INTERVAL_MS) return;
  lastLoginAudit.set(ip, now);
  auditLog('login_success', ip, username);
}

function loginLockedSeconds(ip: string, now: number): number {
  const entry = loginFailures.get(ip);
  if (!entry || entry.lockedUntil <= now) return 0;
  return Math.ceil((entry.lockedUntil - now) / 1000);
}

function recordLoginFailure(ip: string, now: number): void {
  let entry = loginFailures.get(ip);
  // A failure inside an active lockout must not restart the count: attempts
  // that were already verifying when the lock was set still land here, and
  // resetting would silently clear the lock. Only a fresh window (no entry, or
  // one whose window has passed) starts over.
  if (!entry || now - entry.first > LOGIN_WINDOW_MS) {
    entry = { count: 0, first: now, lockedUntil: 0 };
    loginFailures.set(ip, entry);
  }
  entry.count += 1;
  // Only an unlocked entry starts a cooldown, so the lock lasts the documented
  // 15 minutes rather than being extended by attempts that pile up behind it.
  if (entry.count >= LOGIN_MAX_FAILURES && entry.lockedUntil <= now) {
    entry.lockedUntil = now + LOGIN_LOCKOUT_MS;
  }
}

// Periodically drop expired failure state so the map stays bounded.
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of loginFailures) {
    if (entry.lockedUntil > 0 && entry.lockedUntil <= now) loginFailures.delete(ip);
    else if (entry.lockedUntil === 0 && now - entry.first > LOGIN_WINDOW_MS) loginFailures.delete(ip);
  }
  for (const [ip, at] of lastLoginAudit) {
    if (now - at >= LOGIN_SUCCESS_AUDIT_INTERVAL_MS) lastLoginAudit.delete(ip);
  }
}, 5 * 60_000).unref();

// Setup can succeed exactly once, so only one first-run request may run at a
// time. Without this every concurrent POST /api/setup would spend a full scrypt
// hash before discovering that another request had already created the account,
// letting an unauthenticated burst fill the hash queue.
let setupInFlight = false;

function loadIndexHtml(): string {
  try {
    return fs.readFileSync(INDEX_HTML_PATH, 'utf8');
  } catch {
    return (
      '<!doctype html><meta charset="utf-8"><title>LocaPeer Relay Administrator</title>' +
      `<p>Administrator UI not found at ${INDEX_HTML_PATH}</p>`
    );
  }
}

let cachedFavicon: string | null = null;

function loadFavicon(): string {
  if (cachedFavicon === null) {
    try {
      cachedFavicon = fs.readFileSync(FAVICON_PATH, 'utf8');
    } catch {
      cachedFavicon = '';
    }
  }
  return cachedFavicon;
}

function parseBasicAuth(req: http.IncomingMessage): { username: string; password: string } | null {
  // Parse the header manually (no regex) so an attacker-controlled
  // Authorization value cannot trigger super-linear regex backtracking.
  const header = req.headers.authorization ?? '';
  if (header.slice(0, 6).toLowerCase() !== 'basic ') return null;
  const encoded = header.slice(6).trim();
  if (!encoded) return null;
  // Buffer.from() decodes base64 leniently and never throws; a decoded value
  // without a colon is rejected below.
  const decoded = Buffer.from(encoded, 'base64').toString('utf8');
  const idx = decoded.indexOf(':');
  if (idx < 0) return null;
  return { username: decoded.slice(0, idx), password: decoded.slice(idx + 1) };
}

// Security + caching headers applied to every admin response: never cache
// panel content, and refuse framing, MIME sniffing, and referrer leakage.
function writeHead(res: http.ServerResponse, status: number, extra: Record<string, string> = {}): void {
  res.writeHead(status, {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...extra,
  });
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  extra: Record<string, string> = {}
): void {
  const data = JSON.stringify(body);
  writeHead(res, status, { 'Content-Type': 'application/json; charset=utf-8', ...extra });
  res.end(data);
}

// A request body that is too large or is not valid JSON is the client's fault
// (400); anything else that fails while answering is the server's (500).
class BadRequestError extends Error {}

async function readJson(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  let text: string;
  try {
    text = await readBody(req);
  } catch {
    throw new BadRequestError('Request body could not be read');
  }
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new BadRequestError('Request body is not valid JSON');
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new BadRequestError('Request body must be a JSON object');
  }
  return body as Record<string, unknown>;
}

// Cross-site request forgery guard for every state-changing request. The panel
// authenticates with Basic auth, and a browser that answered the native login
// prompt attaches those credentials to any request for this origin, including
// a form another site submits; /api/setup needs no credentials at all. Browsers
// always send Origin on non-GET requests, so a request whose Origin does not
// name this host (or that Fetch Metadata marks as cross-site) came from another
// site's page. Clients that are not browsers (curl, scripts) send neither
// header and are unaffected.
function isCrossSiteRequest(req: http.IncomingMessage): boolean {
  // Fetch Metadata is set by the browser and cannot be forged by a page, so it
  // decides when present (it also survives a proxy that rewrites Host).
  // "same-site" is refused too: the relay port on the same host is same-site.
  const site = req.headers['sec-fetch-site'];
  if (site !== undefined) return site !== 'same-origin' && site !== 'none';
  const origin = req.headers.origin;
  if (origin === undefined) return false;
  try {
    return new URL(origin).host !== (req.headers.host ?? '');
  } catch {
    // "null" (sandboxed frames, file: pages) or a malformed value.
    return true;
  }
}

// The panel is a single inline-script page, so the CSP uses a per-request
// nonce instead of 'unsafe-inline': the server injects the same random value
// into the header and into the page's <style>/<script> tags.
const CSP_NONCE_PLACEHOLDER = '__CSP_NONCE__';

function buildCsp(nonce: string): string {
  return [
    "default-src 'self'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "img-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let bytes = 0;
    req.on('data', (chunk: Buffer) => {
      bytes += chunk.length;
      if (bytes > 1024 * 1024) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks, bytes).toString('utf8')));
    req.on('error', reject);
  });
}

// The connector's version report comes from the tunnel container, so when it
// is missing the tunnel status explains why (not running, not connected).
function connectorResponse(state: ConnectorState): ConnectorState & { tunnel: TunnelStatus } {
  return { ...state, tunnel: getTunnelStatus() };
}

// Settings whose values must never be written to the audit log or echoed back
// through it (tunnel token, ban-list token).
const SECRET_SETTING_KEYS = new Set(SETTING_DEFS.filter((def) => def.secret).map((def) => def.key));

// Audit entries persist in the database and are readable from the panel, so
// secret values are redacted before the change is recorded.
function redactSettings(values: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(values)) {
    out[key] = SECRET_SETTING_KEYS.has(key) ? '[redacted]' : value;
  }
  return out;
}

// Constant-time string comparison (hash both sides so lengths match).
function safeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function getStats(): Record<string, unknown> {
  const dbSpace = getDbSpaceStats();
  // Connections come from the shared lease table, so they are already
  // fleet-wide. Buffers are live only in each process's memory; this process's
  // values are instant and the others' are read from their latest heartbeat.
  const otherProcesses = getOtherProcessStats(PROCESS_ID);
  return {
    version: RELAY_VERSION,
    startedAt: STARTED_AT,
    connections: countLiveConnections(),
    maxConnectionsSeen: Math.max(getMaxConnectionsSeen(), getSharedMaxConnections()),
    connectionsPerIp: countLiveConnectionsByIp(),
    events: countEvents(),
    dbSizeBytes: getDbSizeBytes(),
    dbFreePages: dbSpace.freePages,
    dbFreeBytes: dbSpace.freeBytes,
    dbReclaimedBytes: getReclaimedBytes(),
    uptimeSeconds: Math.floor((Date.now() - STARTED_AT) / 1000),
    tunnel: getTunnelStatus(),
    bansActive: countActiveBans(),
    sendBufferBytes: getBufferedSendBytes() + otherProcesses.sendBytes,
    reqRetainedBytes: getRetainedReqBytes() + otherProcesses.reqBytes,
  };
}

let statsBroadcastTimer: NodeJS.Timeout | null = null;

function endStatsStream(res: http.ServerResponse): void {
  sseClients.delete(res);
  try {
    res.end();
  } catch {
    // The 'close' handler removes clients that are already gone.
  }
}

// End streams opened with credentials that are no longer current. Runs on every
// broadcast and heartbeat so a rotation made by another relay process closes
// them too.
function closeRevokedStatsStreams(stamp: string): void {
  for (const [res, clientStamp] of sseClients) {
    if (clientStamp !== stamp) endStatsStream(res);
  }
}

function broadcastStats(): void {
  if (sseClients.size === 0 || statsBroadcastTimer) return;
  statsBroadcastTimer = setTimeout(() => {
    statsBroadcastTimer = null;
    if (sseClients.size === 0) return;
    closeRevokedStatsStreams(adminCredentialsStamp());
    const frame = `event: stats\ndata: ${JSON.stringify(getStats())}\n\n`;
    for (const res of sseClients.keys()) {
      try {
        if (res.writableNeedDrain) {
          res.destroy();
          continue;
        }
        res.write(frame);
      } catch {
        // The 'close' handler removes dead clients; ignore write failures.
      }
    }
  }, STATS_BROADCAST_INTERVAL_MS);
  statsBroadcastTimer.unref();
}

relayEvents.on('stats', broadcastStats);

// End every open live-stats stream. Used when the admin credentials change: a
// stream authenticated with the old pair was authorised once, at connect time,
// and would otherwise keep receiving stats indefinitely. Each client reconnects
// on its own with whatever credentials it holds, so a panel that rotated its
// own pair resumes, and one still using the old password is refused at the
// gate.
function closeStatsStreams(): void {
  for (const res of [...sseClients.keys()]) endStatsStream(res);
}

// Keep SSE connections alive through idle NAT/proxy timeouts and refresh what
// changes without a relay event: tunnel state, expired bans, db size. The panel
// treats a longer silence than a few of these as a dead connection. A stream
// whose credentials were rotated by another relay process is closed here too,
// within one heartbeat.
setInterval(() => {
  if (sseClients.size > 0) {
    closeRevokedStatsStreams(adminCredentialsStamp());
    for (const res of sseClients.keys()) {
      try {
        res.write(': ping\n\n');
      } catch {
        // handled on 'close'
      }
    }
  }
  broadcastStats();
}, SSE_HEARTBEAT_MS).unref();

export function startAdminServer(): http.Server {
  // Prepare the volume shared with the connector before the panel can offer an
  // update or read the version the connector reports.
  ensureConnectorDir();
  // Watch the connector's status report and readiness endpoint, so the panel
  // and /metrics show whether the tunnel is connected rather than whether a
  // token has been saved.
  startTunnelMonitor();
  const server = http.createServer(async (req, res) => {
    const pathname = (req.url ?? '/').split('?')[0];
    try {
      if (req.method !== 'GET' && req.method !== 'HEAD' && isCrossSiteRequest(req)) {
        sendJson(res, 403, { error: 'Cross-site requests are not allowed' });
        return;
      }

      // Public: the panel shell and the status probe (setup vs login).
      if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
        const nonce = crypto.randomBytes(16).toString('base64');
        const html = loadIndexHtml().split(CSP_NONCE_PLACEHOLDER).join(nonce);
        writeHead(res, 200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': buildCsp(nonce),
        });
        res.end(html);
        return;
      }

      if (req.method === 'GET' && pathname === '/favicon.svg') {
        writeHead(res, 200, { 'Content-Type': 'image/svg+xml; charset=utf-8' });
        res.end(loadFavicon());
        return;
      }

      if (req.method === 'GET' && pathname === '/api/status') {
        sendJson(res, 200, { setupRequired: !isAdminConfigured(), version: RELAY_VERSION });
        return;
      }

      // Liveness probe for Docker healthchecks and uptime monitors. Kept
      // unauthenticated on purpose (the admin port is LAN-only); it also
      // verifies the database answers a query.
      if (req.method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          ok: true,
          version: RELAY_VERSION,
          connections: countLiveConnections(),
          events: countEvents(),
          tunnel: getTunnelStatus(),
        });
        return;
      }

      // Prometheus metrics endpoint - unauthenticated for scraping.
      if (req.method === 'GET' && pathname === '/metrics') {
        if (settings.getInt('METRICS_ENABLED') !== 1) {
          sendJson(res, 404, { error: 'Not found' });
          return;
        }
        const token = settings.getString('METRICS_TOKEN');
        if (token && !safeEqual(req.headers.authorization ?? '', `Bearer ${token}`)) {
          writeHead(res, 401, { 'WWW-Authenticate': 'Bearer' });
          res.end('Unauthorized');
          return;
        }
        const stats = getStats();
        const tunnel = getTunnelStatus();
        const lines = [
          '# HELP relay_connections Current active WebSocket connections.',
          '# TYPE relay_connections gauge',
          `relay_connections ${stats.connections}`,
          '',
          '# HELP relay_connections_seen_max Maximum connections seen since startup.',
          '# TYPE relay_connections_seen_max gauge',
          `relay_connections_seen_max ${stats.maxConnectionsSeen}`,
          '',
          '# HELP relay_events_total Total events stored in the database.',
          '# TYPE relay_events_total gauge',
          `relay_events_total ${stats.events}`,
          '',
          '# HELP relay_db_size_bytes Database file size in bytes.',
          '# TYPE relay_db_size_bytes gauge',
          `relay_db_size_bytes ${stats.dbSizeBytes}`,
          '',
          '# HELP relay_db_free_pages Free pages in the database file that maintenance can return to the filesystem.',
          '# TYPE relay_db_free_pages gauge',
          `relay_db_free_pages ${stats.dbFreePages}`,
          '',
          '# HELP relay_db_free_bytes Bytes held in free database pages.',
          '# TYPE relay_db_free_bytes gauge',
          `relay_db_free_bytes ${stats.dbFreeBytes}`,
          '',
          '# HELP relay_db_reclaimed_bytes_total Bytes returned to the filesystem by maintenance since startup.',
          '# TYPE relay_db_reclaimed_bytes_total counter',
          `relay_db_reclaimed_bytes_total ${stats.dbReclaimedBytes}`,
          '',
          '# HELP relay_bans_active IP addresses currently banned.',
          '# TYPE relay_bans_active gauge',
          `relay_bans_active ${stats.bansActive}`,
          '',
          '# HELP relay_ws_send_buffer_bytes Bytes queued in WebSocket send buffers; a sustained value near the high-water mark means a client is not reading.',
          '# TYPE relay_ws_send_buffer_bytes gauge',
          `relay_ws_send_buffer_bytes ${stats.sendBufferBytes}`,
          '',
          '# HELP relay_req_retained_bytes Bytes of stored events held in fetched-but-unsent REQ pages; bounded per connection and split between its paused subscriptions.',
          '# TYPE relay_req_retained_bytes gauge',
          `relay_req_retained_bytes ${stats.reqRetainedBytes}`,
          '',
          '# HELP relay_tunnel_configured Whether a tunnel token is configured for this relay.',
          '# TYPE relay_tunnel_configured gauge',
          `relay_tunnel_configured ${tunnel.configured ? 1 : 0}`,
          '',
          '# HELP relay_tunnel_connected Whether the connector reports the tunnel connected through its readiness endpoint.',
          '# TYPE relay_tunnel_connected gauge',
          `relay_tunnel_connected ${tunnel.connected ? 1 : 0}`,
          '',
          ...(tunnel.version
            ? [
                '# HELP relay_tunnel_info Version of the cloudflared binary the connector reports running.',
                '# TYPE relay_tunnel_info gauge',
                `relay_tunnel_info{version="${tunnel.version}"} 1`,
                '',
              ]
            : []),
          '# HELP relay_tunnel_last_error_timestamp_seconds When the connector last logged an error, 0 if none. The text is shown in the panel.',
          '# TYPE relay_tunnel_last_error_timestamp_seconds gauge',
          `relay_tunnel_last_error_timestamp_seconds ${tunnel.lastErrorAt ? Math.floor(tunnel.lastErrorAt / 1000) : 0}`,
          '',
          '# HELP relay_uptime_seconds Relay uptime in seconds.',
          '# TYPE relay_uptime_seconds gauge',
          `relay_uptime_seconds ${stats.uptimeSeconds}`,
          '',
        ];
        writeHead(res, 200, {
          'Content-Type': 'text/plain; version=0.0.4; charset=utf-8',
        });
        res.end(lines.join('\n'));
        return;
      }

      // Active bans as plain text, one IP per line, for firewall block lists
      // (e.g. an OPNsense "URL Table (IPs)" alias). Unauthenticated like
      // /metrics unless BANLIST_TOKEN is set, since firewalls fetching a URL
      // table generally can't send credentials.
      if (req.method === 'GET' && pathname === '/api/banlist.txt') {
        if (settings.getInt('BANLIST_ENABLED') !== 1) {
          sendJson(res, 404, { error: 'Not found' });
          return;
        }
        const token = settings.getString('BANLIST_TOKEN');
        const given = new URL(req.url || '/', 'http://localhost').searchParams.get('token') ?? '';
        if (token && !safeEqual(given, token)) {
          writeHead(res, 403, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Forbidden\n');
          return;
        }
        const ips = listActiveBans().map((b) => b.ip);
        writeHead(res, 200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(ips.length ? ips.join('\n') + '\n' : '');
        return;
      }

      // First-run account creation; only allowed before an account exists.
      if (req.method === 'POST' && pathname === '/api/setup') {
        if (isAdminConfigured()) {
          sendJson(res, 409, { error: 'Administrator account already configured' });
          return;
        }
        if (setupInFlight) {
          sendJson(res, 409, { error: 'Administrator setup already in progress' });
          return;
        }
        setupInFlight = true;
        try {
          const body = await readJson(req);
          const setupIp = req.socket.remoteAddress ?? 'unknown';
          const errors = await createAdminAccount(body.username, body.password);
          if (errors.length > 0) {
            sendJson(res, 400, { errors });
            return;
          }
          auditLog('admin_setup', setupIp, String(body.username).trim());
          sendJson(res, 200, { ok: true });
        } finally {
          setupInFlight = false;
        }
        return;
      }

      // Everything below requires the admin account.
      if (!isAdminConfigured()) {
        sendJson(res, 401, { error: 'Administrator account not configured' });
        return;
      }
      // Gate failed attempts by IP so the login cannot be brute-forced.
      const ip = req.socket.remoteAddress ?? 'unknown';
      const now = Date.now();
      const lockedFor = loginLockedSeconds(ip, now);
      if (lockedFor > 0) {
        sendJson(
          res,
          429,
          { error: 'Too many failed attempts - try again later', retryAfterSeconds: lockedFor },
          { 'Retry-After': String(lockedFor) }
        );
        return;
      }

      // Concurrent attempts are bounded by the hash queue in auth.ts, which
      // sheds overflow by refusing the derivation. That answer says nothing
      // about the credentials, so it is reported as overload and kept out of the
      // failure counter: a panel burst must not lock out the administrator who
      // sent it.
      const creds = parseBasicAuth(req);
      // Captured before verification so a stream opened with an older pair can
      // never be labelled as current if the credentials rotate during hashing.
      const isStatsStream = req.method === 'GET' && pathname === '/api/stats/stream';
      const credStamp = isStatsStream ? adminCredentialsStamp() : '';
      const result = creds ? await verifyAdmin(creds.username, creds.password) : 'denied';
      if (result === 'busy') {
        sendJson(
          res,
          503,
          { error: 'The relay is busy hashing passwords - try again', retryAfterSeconds: 1 },
          { 'Retry-After': '1' }
        );
        return;
      }
      if (result !== 'ok' || !creds) {
        // Fresh timestamp: the verification above took a while, and the window
        // and lockout have to be measured from when the failure was decided.
        if (req.headers.authorization) {
          recordLoginFailure(ip, Date.now());
          auditLog('login_failure', ip, creds?.username ?? 'unknown');
        }
        // The in-page form handles errors itself. Preserve the standard Basic
        // challenge for HTTP clients and ordinary browser navigation.
        if (req.headers['x-locapeer-panel'] === '1') {
          sendJson(res, 401, { error: 'Invalid username or password' });
          return;
        }
        writeHead(res, 401, { 'WWW-Authenticate': 'Basic realm="LocaPeer Relay Administrator", charset="UTF-8"' });
        res.end('Unauthorized');
        return;
      }
      loginFailures.delete(ip);
      auditLoginSuccess(ip, creds.username, now);

      if (req.method === 'GET' && pathname === '/api/stats/stream') {
        writeHead(res, 200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'X-Accel-Buffering': 'no',
        });
        res.flushHeaders();
        res.write(`event: stats\ndata: ${JSON.stringify(getStats())}\n\n`);
        sseClients.set(res, credStamp);
        req.on('close', () => {
          sseClients.delete(res);
          res.end();
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/settings') {
        sendJson(res, 200, {
          defs: SETTING_DEFS,
          values: settings.snapshot(),
          sources: settings.sourceSnapshot(),
          tunnelEnvPath: settings.tunnelEnvPath,
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/logs') {
        sendJson(res, 200, { issues: getRecentIssues() });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/audit') {
        const params = new URL(req.url || '/', 'http://localhost').searchParams;
        const limit = parseInt(params.get('limit') || '100', 10);
        const offset = parseInt(params.get('offset') || '0', 10);
        sendJson(res, 200, {
          entries: getAuditLog(limit, offset),
          total: countAuditLog(),
          retention: AUDIT_RETENTION_ROWS,
        });
        return;
      }

      if (req.method === 'PUT' && pathname === '/api/settings') {
        const body = await readJson(req);
        const values = body.values ?? {};
        if (typeof values !== 'object' || values === null || Array.isArray(values)) {
          sendJson(res, 400, { error: 'Settings must be an object' });
          return;
        }
        const patch = values as Record<string, unknown>;
        const errors = settings.setMany(patch);
        if (Object.keys(errors).length > 0) {
          sendJson(res, 400, { errors });
          return;
        }
        // Recorded only once applied: a refused value changed nothing.
        auditLog('settings_change', ip, JSON.stringify(redactSettings(patch)));
        sendJson(res, 200, { values: settings.snapshot(), sources: settings.sourceSnapshot() });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/connector') {
        const refresh = new URL(req.url ?? '/', 'http://localhost').searchParams.get('refresh') === '1';
        sendJson(res, 200, connectorResponse(await getConnectorState(refresh)));
        return;
      }

      // Download a cloudflared release into the volume the tunnel container
      // mounts, after checking it against the digest GitHub publishes. This
      // needs no Docker access: the connector container restarts itself when
      // the version file changes.
      if (req.method === 'POST' && pathname === '/api/connector') {
        const body = await readJson(req);
        try {
          const state = await installConnector(body.version);
          auditLog('connector_update', ip, state.managed ?? '');
          sendJson(res, 200, connectorResponse(state));
        } catch (err) {
          if (!(err instanceof ConnectorError)) throw err;
          sendJson(res, err.status, { error: err.message });
        }
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/connector') {
        try {
          const state = await resetConnector();
          auditLog('connector_reset', ip, '');
          sendJson(res, 200, connectorResponse(state));
        } catch (err) {
          if (!(err instanceof ConnectorError)) throw err;
          sendJson(res, err.status, { error: err.message });
        }
        return;
      }

      // Rotate the admin credentials. The request is authenticated with the
      // current pair, so the panel can replace it without asking for the old
      // password again; the old password stops working immediately.
      if (req.method === 'POST' && pathname === '/api/credentials') {
        const body = await readJson(req);
        const errors = await changeAdminCredentials(body.username, body.password);
        if (errors.length > 0) {
          sendJson(res, 400, { errors });
          return;
        }
        // The old password no longer authorises anything, including streams
        // that were opened with it and are still being written to.
        closeStatsStreams();
        auditLog('admin_credentials_change', ip, String(body.username).trim());
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/bans') {
        sendJson(res, 200, { bans: listActiveBans() });
        return;
      }

      if (req.method === 'DELETE' && pathname.startsWith('/api/bans/')) {
        let target: string;
        try {
          target = decodeURIComponent(pathname.slice('/api/bans/'.length));
        } catch {
          throw new BadRequestError('Malformed address');
        }
        const removed = unbanIp(target);
        auditLog('unban', ip, target);
        broadcastStats();
        sendJson(res, removed ? 200 : 404, removed ? { ok: true } : { error: 'Not banned' });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/stats') {
        sendJson(res, 200, getStats());
        return;
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      // Never echo exception text back to the client: error messages can
      // carry attacker-influenced data (and would be rendered by the panel).
      // Log the detail server-side and reply with a generic message.
      const badRequest = err instanceof BadRequestError;
      if (!badRequest) error('[admin] request failed:', err);
      // A failure after the response started (e.g. mid-stream) cannot be
      // answered again; writing headers twice would throw and turn the error
      // into an unhandled rejection.
      if (res.headersSent) {
        res.end();
        return;
      }
      if (badRequest) sendJson(res, 400, { error: 'Bad request' });
      else sendJson(res, 500, { error: 'Internal server error' });
    }
  });

  // Never take the relay down just because the admin port is unavailable
  // (e.g. two processes racing to bind, or another service on the port).
  server.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EADDRINUSE') {
      error(`[admin] port ${ADMIN_PORT} already in use - admin panel disabled`);
    } else {
      error('[admin] server error:', err);
    }
  });

  // listen() throws on an out-of-range port, which would take the whole relay
  // down; a bad admin setting only disables the panel, like a port in use.
  if (!Number.isInteger(ADMIN_PORT) || ADMIN_PORT < 1 || ADMIN_PORT > 65535) {
    error(
      `[admin] invalid ADMIN_PORT "${ADMIN_PORT_RAW}" (expected an integer between 1 and 65535) - admin panel disabled`
    );
    return server;
  }

  server.listen(ADMIN_PORT, ADMIN_HOST);
  log(`admin panel on http://${ADMIN_HOST}:${ADMIN_PORT}`);
  return server;
}
