import fs from 'fs';
import path from 'path';
import { isIP } from 'net';
import { DB_PATH, deleteSettingValue, getSettingsRows, runInTransaction, setSettingValue } from './db';
import { error, setLogPolicy } from './log';

// Definitions of the settings surfaced in the admin panel. Each key doubles
// as the environment variable name, so existing deployments keep working:
// the environment provides the initial default, and the database overrides
// it once a value is changed through the admin panel.
export interface SettingDef {
  key: string;
  kind: 'int' | 'string';
  default: number | string;
  min?: number;
  max?: number;
  group: string;
  label: string;
  help?: string;
  secret?: boolean;
  applyNote?: string;
  format?: 'cidrs' | 'pubkeys' | 'relayUrl' | 'logLevel';
  // On/off setting: the panel renders a switch instead of a 1/0 number field.
  // The stored value is still "1"/"0", which is what kind 'int' validates.
  bool?: boolean;
}

export const SETTING_DEFS: SettingDef[] = [
  {
    key: 'MAX_CONNECTIONS',
    kind: 'int',
    default: 100,
    min: 1,
    max: 100000,
    group: 'Connections',
    label: 'Max Connections (Global)',
    help: 'Hard cap on concurrent connections, shared across all relay processes that use the same database.',
  },
  {
    key: 'MAX_CONNECTIONS_PER_IP',
    kind: 'int',
    default: 25,
    min: 1,
    max: 10000,
    group: 'Connections',
    label: 'Max Connections Per IP',
    help: 'Concurrent connections allowed from a single address.',
  },
  {
    key: 'IP_CONNECT_RATE',
    kind: 'int',
    default: 5,
    min: 1,
    max: 100000,
    group: 'Connections',
    label: 'New Connections Per Second Per IP',
    help: 'Token refill rate for new connection attempts from one address.',
  },
  {
    key: 'IP_CONNECT_BURST',
    kind: 'int',
    default: 25,
    min: 1,
    max: 100000,
    group: 'Connections',
    label: 'New Connection Burst Per IP',
    help: 'How many new connections an address may open at once before throttling starts.',
  },
  {
    key: 'TRUST_CF_CONNECTING_IP',
    kind: 'int',
    default: 1,
    min: 0,
    max: 1,
    group: 'Connections',
    label: 'Trust CF-Connecting-IP',
    bool: true,
    help: 'Use the client address Cloudflare passes in the CF-Connecting-IP header for the per-IP limits. Only honoured when the connection comes from a trusted proxy: an address in Trusted Proxy Addresses, or, while that list is empty, a loopback or private address (e.g. the cloudflared container), so internet clients cannot spoof it. Without it, all clients behind the tunnel share one address and one set of per-IP limits.',
  },
  {
    key: 'RATE_LIMIT_MESSAGES',
    kind: 'int',
    default: 60,
    min: 1,
    max: 100000,
    group: 'Rate Limiting',
    label: 'Messages Per Second Per Connection',
    help: 'Token refill rate for inbound messages on one connection.',
  },
  {
    key: 'RATE_LIMIT_BURST',
    kind: 'int',
    default: 100,
    min: 1,
    max: 100000,
    group: 'Rate Limiting',
    label: 'Message Burst Per Connection',
    help: 'How many messages a connection may send at once before throttling starts. A connection that keeps sending past the burst is disconnected after max(10, this value) consecutive throttled messages, which counts as message flooding (5 auto-ban strikes).',
  },
  {
    key: 'AUTHOR_EVENT_LIMIT',
    kind: 'int',
    default: 1000,
    min: 1,
    max: 1000000,
    group: 'Rate Limiting',
    label: 'Events Per Author Per Window',
    help: 'How many events one author key may publish within the window, counted across every connection, address and relay process sharing this database, so spreading a flood over many IPs does not multiply the allowance. Later events are refused with OK false "rate-limited:". Kind-5 deletions are exempt so an author can always retract events. Gift wraps (kinds 1059 and 21059) are signed by a one-time key, so each one counts against the sending address and the recipient instead, each with this same allowance.',
  },
  {
    key: 'AUTHOR_EVENT_WINDOW_SECONDS',
    kind: 'int',
    default: 60,
    min: 1,
    max: 86400,
    group: 'Rate Limiting',
    label: 'Author Write Window (Seconds)',
    help: 'Fixed window over which the per-author event limit is counted.',
  },
  {
    key: 'AUTOBAN_ENABLED',
    kind: 'int',
    default: 1,
    min: 0,
    max: 1,
    group: 'Auto-Ban',
    label: 'Auto-Ban Misbehaving IPs',
    bool: true,
    help: 'Ban an IP that keeps sending invalid or badly signed events, malformed messages or broken WebSocket frames, floods messages until the relay disconnects it, or opens connections too fast. Loopback and private addresses are never banned.',
  },
  {
    key: 'AUTOBAN_STRIKES',
    kind: 'int',
    default: 20,
    min: 1,
    max: 100000,
    group: 'Auto-Ban',
    label: 'Strikes Before Ban',
    help: 'Invalid events, malformed messages and too-fast connections count 1 strike each; a WebSocket framing violation counts 2; a connection closed for message flooding counts 5.',
  },
  {
    key: 'AUTOBAN_WINDOW_SECONDS',
    kind: 'int',
    default: 300,
    min: 10,
    max: 86400,
    group: 'Auto-Ban',
    label: 'Strike Window (Seconds)',
    help: 'Strikes must add up within this window; the count resets after it.',
  },
  {
    key: 'AUTOBAN_DURATION_MINUTES',
    kind: 'int',
    default: 60,
    min: 1,
    max: 525600,
    group: 'Auto-Ban',
    label: 'Ban Duration (Minutes)',
    help: 'Length of a first ban. Each repeat ban within 7 days of the last one doubles it, up to 7 days.',
  },
  {
    key: 'BANLIST_TOKEN',
    kind: 'string',
    default: '',
    group: 'Firewall Block List',
    label: 'Ban List Token (Optional)',
    secret: true,
    help: 'If set, the plain-text ban list at /api/banlist.txt requires ?token=<this value>. Leave empty to serve it to anyone who can reach the administrator panel.',
  },
  {
    key: 'MAX_SUBS',
    kind: 'int',
    default: 20,
    min: 1,
    max: 1000,
    group: 'Events & Queries',
    label: 'Max Subscriptions Per Connection',
  },
  {
    key: 'MAX_FILTERS',
    kind: 'int',
    default: 10,
    min: 1,
    max: 100,
    group: 'Events & Queries',
    label: 'Max Filters Per REQ',
  },
  {
    key: 'MAX_EVENT_TAGS',
    kind: 'int',
    default: 2500,
    min: 1,
    max: 100000,
    group: 'Events & Queries',
    label: 'Max Tags Per Event',
  },
  {
    key: 'MAX_FILTER_ARRAY',
    kind: 'int',
    default: 100,
    min: 1,
    max: 10000,
    group: 'Events & Queries',
    label: 'Max Values Per Filter Array',
    help: 'Caps ids, authors, kinds and #tag arrays in REQ filters.',
  },
  {
    key: 'MAX_EVENT_SIZE',
    kind: 'int',
    // LocaPeer sends images (up to 150 KB JPEG) and files (up to 100 KB) inline,
    // gift-wrapped (NIP-59): Base64, then two rounds of NIP-44 padding and Base64
    // make one image event ~430 KB, so 64 KB would reject them.
    default: 524288,
    min: 1024,
    max: 1048576,
    group: 'Events & Queries',
    label: 'Max Event Size (Bytes)',
    help: 'Largest serialized event that will be accepted. LocaPeer image and file messages wrap to about 430 KB; keep this at 512 KB or more.',
  },
  {
    key: 'WS_PING_INTERVAL_MS',
    kind: 'int',
    // Below Cloudflare's ~100 s idle cutoff, but no lower than needed: every ping
    // wakes a phone's radio, and the LocaPeer app itself probes only every 120 s.
    default: 75000,
    min: 1000,
    max: 3600000,
    group: 'Keepalive',
    label: 'WebSocket Ping Interval (ms)',
    help: 'How often the relay pings each connection. Keeps idle connections alive through Cloudflare and other intermediaries, and drops dead peers.',
  },
  {
    key: 'TUNNEL_TOKEN',
    kind: 'string',
    default: '',
    group: 'Cloudflare Tunnel',
    label: 'Cloudflare Tunnel Token',
    secret: true,
    help: 'Written to tunnel.env next to the database. The bundled cloudflared container re-reads it and restarts the connector within a few seconds; a connector started outside this compose file needs its own restart.',
  },
  {
    key: 'RETENTION_DAYS',
    kind: 'int',
    default: 0,
    min: 0,
    max: 36500,
    group: 'Data Retention',
    label: 'Event Retention (Days)',
    help: 'Delete events older than this many days. Set to 0 to keep events forever (default).',
  },
  {
    key: 'RELAY_NAME',
    kind: 'string',
    default: 'LocaPeer Relay',
    group: 'Relay Identity (NIP-11)',
    label: 'Relay Name',
    help: 'Displayed in NIP-11 relay information and browser tabs.',
  },
  {
    key: 'RELAY_DESCRIPTION',
    kind: 'string',
    default: 'A self-hosted Nostr relay for the LocaPeer network.',
    group: 'Relay Identity (NIP-11)',
    label: 'Relay Description',
    help: 'Short description returned in NIP-11 relay information responses.',
  },
  {
    key: 'RELAY_CONTACT',
    kind: 'string',
    default: '',
    group: 'Relay Identity (NIP-11)',
    label: 'Relay Contact',
    help: 'Contact address (e.g. email, npub) returned in NIP-11. Optional.',
  },
  { key: 'TRUSTED_PROXY_CIDRS', kind: 'string', default: '', group: 'Connections',
    label: 'Trusted Proxy Addresses', format: 'cidrs',
    help: 'Comma-separated proxy addresses or CIDRs. An empty list uses the existing private-address trust policy.' },
  { key: 'BANLIST_ENABLED', kind: 'int', default: 1, min: 0, max: 1, bool: true,
    group: 'Firewall Block List', label: 'Firewall Ban Feed', help: 'Allow downloading the plain-text firewall feed.' },
  { key: 'METRICS_ENABLED', kind: 'int', default: 1, min: 0, max: 1, bool: true,
    group: 'Monitoring', label: 'Prometheus Metrics' },
  { key: 'METRICS_TOKEN', kind: 'string', default: '', secret: true,
    group: 'Monitoring', label: 'Metrics Bearer Token',
    help: 'Optional token for the Authorization: Bearer header on /metrics.' },
  { key: 'LOG_LEVEL', kind: 'string', default: 'info', format: 'logLevel',
    group: 'Logging', label: 'Log Level', help: 'How much the relay writes to its console log. Warnings and errors are always written.' },
  { key: 'LOG_REDACT_CLIENT_IPS', kind: 'int', default: 0, min: 0, max: 1, bool: true,
    group: 'Logging', label: 'Redact Client IPs in Logs',
    help: 'Hide client addresses in console logs. Admin bans and the audit database retain addresses.' },
  { key: 'PRIVATE_RELAY_ENABLED', kind: 'int', default: 0, min: 0, max: 1, bool: true,
    group: 'Private Relay', label: 'Require NIP-42 Authentication',
    help: 'Require an authorized Nostr key for protocol reads and writes. Save the relay URL and keys before enabling.' },
  { key: 'PRIVATE_RELAY_URL', kind: 'string', default: '', format: 'relayUrl',
    group: 'Private Relay', label: 'Canonical WebSocket URL',
    help: 'The public ws:// or wss:// URL clients use to authenticate, including any path. Required for private mode. Recommended for gift-wrap reads too: without it, a proof only has to name the host the client connected to.' },
  { key: 'GIFT_WRAP_READ_AUTH', kind: 'int', default: 1, min: 0, max: 1, bool: true,
    group: 'Private Relay', label: 'Gift Wraps Only to Their Recipient',
    help: 'Serve NIP-59 gift wraps (kinds 1059 and 21059) only to a connection that has authenticated (NIP-42) as the key they are addressed to, so nobody else can see who receives events and when. LocaPeer authenticates automatically.' },
  { key: 'PRIVATE_RELAY_PUBKEYS', kind: 'string', default: '', format: 'pubkeys',
    group: 'Private Relay', label: 'Allowed Nostr Public Keys',
    help: 'Comma- or space-separated 64-character hexadecimal public keys.' },

];

const DEFS_BY_KEY = new Map(SETTING_DEFS.map((d) => [d.key, d]));

// How often to re-read the settings table so changes made by another relay
// process sharing the database propagate here.
const SETTINGS_RELOAD_INTERVAL_MS = 60_000;

function normalize(def: SettingDef, raw: unknown): string {
  if (typeof raw !== 'string' && typeof raw !== 'number') throw new Error('Enter a value.');
  const value = String(raw).trim();
  if (def.kind === 'int') {
    const number = Number(value);
    if (!value || !Number.isInteger(number) || number < def.min! || number > def.max!) {
      throw new Error(`Must be an integer between ${def.min} and ${def.max}`);
    }
    return String(number);
  }
  if (def.format === 'cidrs' && value) {
    for (const entry of value.split(/[\s,]+/)) {
      const [address, prefix, extra] = entry.split('/');
      const version = isIP(address);
      if (!version || extra !== undefined ||
          (prefix !== undefined && (!/^\d+$/.test(prefix) || Number(prefix) > (version === 4 ? 32 : 128)))) {
        throw new Error('Enter valid IP addresses or CIDRs.');
      }
    }
  }
  if (def.format === 'pubkeys' && value) {
    const keys = value.toLowerCase().split(/[\s,]+/);
    if (keys.some((key) => !/^[a-f0-9]{64}$/.test(key))) throw new Error('Enter hexadecimal Nostr public keys.');
    return [...new Set(keys)].join(', ');
  }
  if (def.format === 'logLevel' && value !== 'info' && value !== 'error') throw new Error('Use info or error.');
  if (def.format === 'relayUrl' && value) {
    const url = parseRelayUrl(value);
    if (!url) throw new Error('Enter a WebSocket URL without credentials, query, or fragment.');
    return url;
  }
  return value;
}

export function parseRelayUrl(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (!['ws:', 'wss:'].includes(url.protocol) || url.username || url.password || url.search || url.hash) return;
    return url.href;
  } catch {
    return undefined;
  }
}

type SettingSource = 'default' | 'environment' | 'saved';

class Settings {
  private values = new Map<string, string>();
  private sources = new Map<string, SettingSource>();
  private baseline = new Map<string, string>();
  private baselineSources = new Map<string, SettingSource>();
  readonly tunnelEnvPath: string;
  lastReload = 0;

  constructor() {
    this.tunnelEnvPath = process.env.TUNNEL_ENV_PATH || path.join(path.dirname(DB_PATH), 'tunnel.env');
    for (const def of SETTING_DEFS) {
      this.baseline.set(def.key, String(def.default));
      this.baselineSources.set(def.key, 'default');
      const env = process.env[def.key];
      if (env === undefined) continue;
      try {
        this.baseline.set(def.key, normalize(def, env));
        this.baselineSources.set(def.key, 'environment');
      } catch {
        // Access policy must fail closed when its bootstrap configuration is invalid.
        if (def.key.startsWith('PRIVATE_RELAY_') || def.key === 'TRUSTED_PROXY_CIDRS') {
          throw new Error(`Invalid value for ${def.key}`);
        }
        error(`[!] ignoring invalid environment setting ${def.key}`);
      }
    }
    this.values = new Map(this.baseline);
    this.sources = new Map(this.baselineSources);
    this.reloadFromDb();
    if (this.getInt('PRIVATE_RELAY_ENABLED') && (!this.getString('PRIVATE_RELAY_URL') || !this.getString('PRIVATE_RELAY_PUBKEYS'))) {
      throw new Error('Private relay requires a URL and at least one allowed public key');
    }
  }

  getInt(key: string): number {
    return Number(this.values.get(key) ?? 0);
  }

  getString(key: string): string {
    return this.values.get(key) ?? '';
  }

  snapshot(): Record<string, string> {
    return Object.fromEntries(this.values);
  }

  sourceSnapshot(): Record<string, SettingSource> {
    return Object.fromEntries(this.sources);
  }

  setMany(patch: Record<string, unknown>): Record<string, string> {
    const errors: Record<string, string> = Object.create(null);
    const normalized = new Map<string, string | null>();
    for (const [key, raw] of Object.entries(patch)) {
      const def = DEFS_BY_KEY.get(key);
      if (!def) { errors[key] = 'Unknown setting'; continue; }
      try {
        normalized.set(key, raw === null ? null : normalize(def, raw));
      } catch (err) {
        errors[key] = (err as Error).message;
      }
    }
    if (Object.keys(errors).length || !normalized.size) return errors;

    try {
      runInTransaction(() => {
        const current = new Map(getSettingsRows());
        const effective = (key: string) => normalized.has(key)
          ? normalized.get(key) ?? this.baseline.get(key)
          : current.get(key) ?? this.baseline.get(key);
        if (effective('PRIVATE_RELAY_ENABLED') === '1' &&
          (!effective('PRIVATE_RELAY_URL') || !effective('PRIVATE_RELAY_PUBKEYS'))) {
          for (const key of normalized.keys()) errors[key] = 'Private relay requires a URL and at least one allowed public key.';
          return;
        }
        for (const [key, value] of normalized) {
          if (value === null) deleteSettingValue(key);
          else setSettingValue(key, value);
        }
      });
    } catch {
      for (const key of normalized.keys()) errors[key] = 'Could not persist';
    }
    if (Object.keys(errors).length) return errors;

    this.reloadFromDb();
    if (normalized.has('TUNNEL_TOKEN')) this.writeTunnelEnv();
    return errors;
  }

  reloadFromDb(): void {
    try {
      const values = new Map(this.baseline);
      const sources = new Map(this.baselineSources);
      for (const [key, value] of getSettingsRows()) {
        const def = DEFS_BY_KEY.get(key);
        if (!def) continue;
        try {
          values.set(key, normalize(def, value));
          sources.set(key, 'saved');
        } catch {
          error(`[!] ignoring invalid saved setting ${key}`);
        }
      }
      this.values = values;
      this.sources = sources;
      setLogPolicy(this.getString('LOG_LEVEL') === 'info', this.getInt('LOG_REDACT_CLIENT_IPS') === 1);
    } catch (err) {
      error('[!] settings reload error:', err);
    }
    this.lastReload = Date.now();
  }

  reloadIfStale(): void {
    if (Date.now() - this.lastReload >= SETTINGS_RELOAD_INTERVAL_MS) {
      this.reloadFromDb();
    }
  }

  // Write the tunnel token to tunnel.env in the shared data volume so the
  // cloudflared wrapper container can source it on its next start. Written
  // atomically; owned by the cloudflared nonroot uid (65532) when possible.
  private writeTunnelEnv(): void {
    // A pasted token can arrive with a trailing newline or stray whitespace;
    // written raw it would add extra lines (and variables) to the env file
    // cloudflared reads.
    const token = this.getString('TUNNEL_TOKEN').replace(/[\r\n]+/g, '');
    const tmp = `${this.tunnelEnvPath}.tmp`;
    try {
      fs.writeFileSync(tmp, `TUNNEL_TOKEN=${token}\n`, { mode: 0o600 });
      try {
        fs.chownSync(tmp, 65532, 65532);
      } catch {
        // Not running as root (e.g. bare-metal dev): fall back to 0644 so
        // the cloudflared container can still read it.
        fs.chmodSync(tmp, 0o644);
      }
      fs.renameSync(tmp, this.tunnelEnvPath);
    } catch (err) {
      error('[!] failed to write tunnel.env:', err);
    }
  }
}

export const settings = new Settings();
