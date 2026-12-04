import fs from 'fs';
import path from 'path';
import { DB_PATH, getSettingsRows, setSettingValue } from './db';
import { error } from './log';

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
    default: 10,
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
    default: 10,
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
    help: 'Use the client address Cloudflare passes in the CF-Connecting-IP header for the per-IP limits. Only honoured when the connection comes from a loopback or private address (e.g. the cloudflared container), so internet clients cannot spoof it. Without it, all clients behind the tunnel share one address and one set of per-IP limits.',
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
    help: 'How many events one author key may publish within the window, counted across every connection, address and relay process sharing this database, so spreading a flood over many IPs does not multiply the allowance. Later events are refused with OK false "rate-limited:". Kind-5 deletions are exempt so an author can always retract events.',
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
    help: 'Ban an IP that keeps sending invalid or badly signed events, malformed messages, floods messages until the relay disconnects it, or opens connections too fast. Loopback and private addresses are never banned.',
  },
  {
    key: 'AUTOBAN_STRIKES',
    kind: 'int',
    default: 20,
    min: 1,
    max: 100000,
    group: 'Auto-Ban',
    label: 'Strikes Before Ban',
    help: 'Invalid events, malformed messages and too-fast connections count 1 strike each; a connection closed for message flooding counts 5.',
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
    group: 'Auto-Ban',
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
    // LocaPeer sends images (up to 150 KB JPEG) and files (up to 100 KB) inline
    // in NIP-44 encrypted DMs; after Base64, NIP-44 padding and Base64 again a
    // single image event serializes to ~310 KB, so 64 KB would reject them.
    default: 524288,
    min: 1024,
    max: 1048576,
    group: 'Events & Queries',
    label: 'Max Event Size (Bytes)',
    help: 'Largest serialized event that will be accepted. LocaPeer image and file messages need ~310 KB; keep this at 512 KB or more.',
  },
  {
    key: 'WS_PING_INTERVAL_MS',
    kind: 'int',
    default: 30000,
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
    applyNote: 'docker compose restart cloudflared',
    help: 'Written to tunnel.env next to the database so the cloudflared container picks it up on its next start.',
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
];

const DEFS_BY_KEY = new Map(SETTING_DEFS.map((d) => [d.key, d]));

// How often to re-read the settings table so changes made by another relay
// process sharing the database propagate here.
const SETTINGS_RELOAD_INTERVAL_MS = 60_000;

class Settings {
  private values = new Map<string, string>();
  readonly tunnelEnvPath: string;
  lastReload = 0;

  constructor() {
    this.tunnelEnvPath =
      process.env.TUNNEL_ENV_PATH || path.join(path.dirname(DB_PATH), 'tunnel.env');
    // Seed from the environment (backwards compatible), then let the
    // database override values that were changed through the admin panel.
    for (const def of SETTING_DEFS) {
      const env = process.env[def.key];
      this.values.set(def.key, env !== undefined ? env : String(def.default));
    }
    this.reloadFromDb();
  }

  getInt(key: string): number {
    const def = DEFS_BY_KEY.get(key);
    if (!def || def.kind !== 'int') return 0;
    const n = Number(this.values.get(key));
    return Number.isInteger(n) ? n : (def.default as number);
  }

  getString(key: string): string {
    return this.values.get(key) ?? '';
  }

  snapshot(): Record<string, string> {
    const out: Record<string, string> = {};
    for (const def of SETTING_DEFS) {
      out[def.key] = this.getString(def.key);
    }
    return out;
  }

  // Apply a partial update. Returns a map of field -> error message; an empty
  // map means every value passed validation and was persisted.
  setMany(patch: Record<string, unknown>): Record<string, string> {
    const errors: Record<string, string> = {};
    const normalized: Record<string, string> = {};

    for (const [key, raw] of Object.entries(patch)) {
      const def = DEFS_BY_KEY.get(key);
      if (!def) {
        errors[key] = 'Unknown setting';
        continue;
      }
      const str = typeof raw === 'string' ? raw.trim() : String(raw);
      if (def.kind === 'int') {
        const n = Number(str);
        if (
          !Number.isInteger(n) ||
          n < (def.min ?? 0) ||
          n > (def.max ?? Number.MAX_SAFE_INTEGER)
        ) {
          errors[key] = `Must be an integer between ${def.min} and ${def.max}`;
          continue;
        }
      }
      normalized[key] = str;
    }
    if (Object.keys(errors).length > 0) return errors;

    for (const [key, value] of Object.entries(normalized)) {
      try {
        setSettingValue(key, value);
      } catch (err) {
        error(`[!] failed to persist setting ${key}:`, err);
        errors[key] = 'Could not persist';
        continue;
      }
      this.values.set(key, value);
    }

    if (Object.prototype.hasOwnProperty.call(patch, 'TUNNEL_TOKEN')) {
      this.writeTunnelEnv();
    }
    return errors;
  }

  // Re-read the settings table so changes made by another relay process
  // sharing the database show up here too.
  reloadFromDb(): void {
    try {
      for (const [key, value] of getSettingsRows()) {
        if (DEFS_BY_KEY.has(key)) this.values.set(key, value);
      }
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
