# LocaPeer Relay

A self-hostable [Nostr](https://nostr.com) relay built for [LocaPeer](https://github.com/daygle/LocaPeer). Implements [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md), [NIP-09](https://github.com/nostr-protocol/nips/blob/master/09.md) event deletion, [NIP-11](https://github.com/nostr-protocol/nips/blob/master/11.md) relay information, [NIP-40](https://github.com/nostr-protocol/nips/blob/master/40.md) event expiration and [NIP-42](https://github.com/nostr-protocol/nips/blob/master/42.md) authentication, and stores events in a local SQLite database. [NIP-59](https://github.com/nostr-protocol/nips/blob/master/59.md) gift wraps, which LocaPeer sends every event in, are served only to the recipient once it has signed in with NIP-42 (see [Gift wraps](#gift-wraps)). Replaceable and addressable events follow NIP-01: only the newest version per author (and `d` tag) is kept, and an older version sent later is refused. Ephemeral events (kinds 20000-29999) are forwarded to live subscribers but never stored.

## Quick start with Docker (recommended)

```bash
cd /opt
git clone https://github.com/daygle/locapeer-relay.git
cd locapeer-relay
docker compose up -d
```

The relay listens on `ws://localhost:7777` by default. For LocaPeer clients,
give the relay a secure `wss://` endpoint through a [Cloudflare Tunnel](#cloudflare-tunnel-optional)
or a [TLS reverse proxy](#reverse-proxy-with-nginx-https--wss). In LocaPeer,
open **Settings → Relays** and add your relay’s URL under **Custom Relays**,
for example `wss://relay.example.com`.

## Configuration

Startup options use environment variables. Runtime settings can also be changed
in the [administrator panel](#admin-panel).

| Variable | Default | Description |
|---|---|---|
| `PORT` | `7777` | WebSocket port |
| `DB_PATH` | `relay.db` (cwd) | Path to SQLite database file |
| `MAX_SUBS` | `20` | Max concurrent subscriptions per connection |
| `MAX_FILTERS` | `10` | Max filters per REQ message |
| `MAX_EVENT_TAGS` | `2500` | Max tags per event |
| `MAX_FILTER_ARRAY` | `100` | Max values per filter array (`ids`, `authors`, `kinds`, `#tags`) |
| `MAX_EVENT_SIZE` | `524288` | Max serialized event size in bytes. LocaPeer image and file messages wrap to about 430 KB, so keep this at 512 KB or more |
| `MAX_CONNECTIONS` | `100` | Global max concurrent connections across all relay processes sharing the same database; extra connections are rejected |
| `MAX_CONNECTIONS_PER_IP` | `25` | Max concurrent connections from a single IP across all relay processes sharing the database |
| `IP_CONNECT_RATE` | `5` | Max new connections per second from a single IP (token refill rate, shared across processes) |
| `IP_CONNECT_BURST` | `25` | Max burst of new connections from a single IP before throttling starts (shared across processes) |
| `TRUST_CF_CONNECTING_IP` | `1` | Read Cloudflare’s `CF-Connecting-IP` header from a trusted direct peer for per-IP limits and bans. Set to `0` to always use the socket address. |
| `TRUSTED_PROXY_CIDRS` | *(empty)* | Trusted direct proxy addresses or CIDRs. An empty list trusts loopback and private peers. |
| `RATE_LIMIT_MESSAGES` | `60` | Max messages per second per connection (token refill rate) |
| `RATE_LIMIT_BURST` | `100` | Max burst of messages per connection before throttling starts. A throttled `REQ` prompts a reconnect so the client can retry its subscriptions. The relay counts reaching `max(10, RATE_LIMIT_BURST)` consecutive throttled messages as flooding (5 strikes, see [Auto-ban](#auto-ban)) |
| `AUTHOR_EVENT_LIMIT` | `1000` | Max events one author key may publish per window, counted across every connection, IP and relay process sharing the database, so spreading a flood over many addresses does not multiply the allowance. Later events get `OK false "rate-limited:"`. Kind-5 deletions are exempt so an author can always retract events. A gift wrap (kinds 1059 and 21059) is signed by a key made for that one event, so it counts against the sending IP and against its recipient instead, each with this allowance |
| `GIFT_WRAP_READ_AUTH` | `1` | Serve gift wraps only to a connection that has authenticated (NIP-42) as their recipient. See [Gift wraps](#gift-wraps) |
| `AUTHOR_EVENT_WINDOW_SECONDS` | `60` | Fixed window over which `AUTHOR_EVENT_LIMIT` is counted |
| `AUTOBAN_ENABLED` | `1` | Automatically ban misbehaving IPs (see [Auto-ban](#auto-ban)); `0` disables |
| `AUTOBAN_STRIKES` | `20` | Strikes within the window that trigger a ban |
| `AUTOBAN_WINDOW_SECONDS` | `300` | Window in which strikes add up |
| `AUTOBAN_DURATION_MINUTES` | `60` | First ban length; each repeat within 7 days doubles it, up to 7 days |
| `BANLIST_TOKEN` | *(empty)* | If set, `/api/banlist.txt` requires `?token=<value>` |
| `WS_PING_INTERVAL_MS` | `75000` | How often the relay sends WebSocket ping frames; clients that do not answer are disconnected, after extra time (up to 10 minutes) if they still have a lot of data to read or are in the middle of sending. Keeps idle connections alive through intermediaries (e.g. Cloudflare) that drop silent connections. Keep it under 100 seconds behind Cloudflare; shorter intervals cost phones more battery |
| `ADMIN_PORT` | `8080` | Administrator panel HTTP port (internal/LAN access only) |
| `ADMIN_HOST` | `0.0.0.0` | Address the administrator panel binds to |
| `TUNNEL_ENV_PATH` | `<db dir>/tunnel.env` | Where the administrator panel writes the Cloudflare tunnel token for the cloudflared container |
| `CONNECTOR_DIR` | `<db dir>/connector` (`/connector` in Compose) | Volume shared with the cloudflared container: the panel installs connector releases here and reads the version it reports |

The administrator account and saved runtime overrides are stored in the relay
database. `PORT`, `DB_PATH`, `ADMIN_PORT`, `ADMIN_HOST` and
`TUNNEL_ENV_PATH` are startup-only environment settings.

### Docker deployment and setting precedence

Use `.env` for host port mappings and the tunnel's bootstrap token. Set
`ADMIN_BIND_ADDRESS` to `127.0.0.1` for access over an SSH port forward,
or to the address of a trusted LAN or VPN interface. `RELAY_BIND_ADDRESS`
controls where Docker publishes the public port. Leaving either binding empty keeps Docker’s default publishing on all interfaces. On bare metal, use `ADMIN_HOST` and
`ADMIN_PORT` directly.

Use optional `relay.env` for runtime options such as `MAX_CONNECTIONS=200`.
The order is built-in default, validated environment override, then saved
administrator override. The panel shows the effective value and its source.
**Reset** removes the saved override and reapplies the environment or built-in
default. Changes to either environment file require recreating the relevant
container. Keep the same Compose files in later commands, including updates.

| Deployment | Compose command |
|---|---|
| Tunnel with only a local admin port | `docker compose -f docker-compose.yml -f compose.tunnel-only.yml --profile tunnel up -d` |
| Tunnel with neither port published | `docker compose -f docker-compose.yml -f compose.unpublished.yml --profile tunnel up -d` |
| Direct relay with the admin port unpublished | `docker compose -f docker-compose.yml -f compose.unpublished-admin.yml up -d` |

The override files require Docker Compose 2.24.4 or newer. Decide how you will
reach the admin panel before unpublishing its port. The tunnel routes to
`http://relay:7777` on the Compose network even when the host port is unpublished.

With `TRUST_CF_CONNECTING_IP=1`, set `TRUSTED_PROXY_CIDRS` to your trusted
proxy addresses or narrowly scoped CIDRs. An empty list preserves the previous
private-peer behavior. For a container whose address changes, use a dedicated
network with a stable address or scope the list to the trusted proxy network.
A mismatch makes the relay use the immediate peer's address instead of the
forwarded address.

| Setting | Default | Effect |
|---|---|---|
| `BANLIST_ENABLED` | `1` | Controls the plain-text feed independently of admin bans. |
| `METRICS_ENABLED` | `1` | Enables Prometheus metrics on the admin listener. |
| `METRICS_TOKEN` | Empty | When configured, requires a bearer token for metrics. Use Prometheus `authorization.credentials_file` to keep the token out of scrape config. |
| `LOG_LEVEL` | `info` | Use `error` to suppress routine console messages. |
| `LOG_REDACT_CLIENT_IPS` | `0` | Redacts client IPs in the relay's console log. Admin bans and audit records continue to show addresses. |
| `TUNNEL_METRICS_URL` | `http://cloudflared:20241` | Where the panel reads the connector's `/ready` endpoint. Compose points it at the tunnel service on the internal network; the port is never published on the host. |

### Private relay

Private mode is off by default. It uses NIP-42 signed challenges to authenticate
protocol reads and writes before allowing them. Set these in **Settings → Access → Private
Relay** or in `relay.env`:

1. Set `PRIVATE_RELAY_URL` to the canonical WebSocket URL used by clients,
   such as `wss://relay.example.com/`.
2. Set `PRIVATE_RELAY_PUBKEYS` to the allowed Nostr public keys as 64-character
   hexadecimal values. Keep private keys on the devices.
3. Confirm all clients support NIP-42, then set `PRIVATE_RELAY_ENABLED=1`.
   LocaPeer answers the relay's challenge automatically with the device's own
   key. Tap the shortened key under your name in LocaPeer's Settings to copy
   the full key for the allowlist. Older LocaPeer builds without NIP-42
   support cannot use private mode.

Allowlisted sessions can read matching history and publish valid events. This is
relay-wide access control, and it does not change the admin panel login. Gift
wraps are still served only to their recipient (see below). Avoid listing a
private relay alongside public relays if you intend to keep events off public
relays.

### Gift wraps

LocaPeer gift-wraps every event (NIP-59): the relay sees a kind 1059 event (or
21059 for short-lived signals) signed by a one-time key, with only the
recipient's `p` tag. With `GIFT_WRAP_READ_AUTH=1`, the default, the relay
serves those events, stored and live, only to a connection that has proved the
recipient's key with NIP-42, as NIP-17 recommends. Nobody else can ask the
relay who receives events, how many or when.

A `REQ` whose filter names a gift-wrap kind and a `#p` key the connection has
not proved is answered with `CLOSED` `auth-required:` and an `AUTH` challenge.
LocaPeer answers it with the device's key and sends its subscriptions again.
Any other filter is served without the gift wraps the connection may not
read. They are left out of the query itself, so they cannot take a result slot
or move a history cursor.

A proof must name this relay. Set `PRIVATE_RELAY_URL` to the URL clients use,
such as `wss://relay.example.com/`, and a proof must name exactly that. Left
empty, a proof only has to name the host the client connected to: that works
with no setup, but a client chooses its own `Host` header, so it does not stop
a proof that another relay collected from being replayed here. Setting the URL
does not turn on private mode.

Because each wrap has a new author key, the per-author limit counts gift wraps
against the sending IP and the recipient instead.

## Auto-ban

The relay bans IP addresses that keep misbehaving. Each offence adds strikes;
`AUTOBAN_STRIKES` strikes within `AUTOBAN_WINDOW_SECONDS` bans the address:

| Offence | Strikes |
|---|---|
| Invalid event (bad structure, id mismatch, bad signature) | 1 |
| Malformed message (unparseable JSON, unknown verb, malformed REQ) | 1 |
| New connection over the per-IP connect rate | 1 |
| Connection closed for message flooding | 5 |
| WebSocket framing violation (frame over 1 MB, invalid UTF-8, unmasked or malformed frame) | 2 |

A forged NIP-42 proof (bad id or signature) counts as an invalid event; a
well-formed proof for a stale challenge does not, since a client can answer a
challenge the relay has just replaced. Network failures such as connection
resets and timeouts never count.

Hitting the per-IP connection cap does not count, since several phones on a
shared address (e.g. mobile CGNAT) can hit it innocently. A legitimate
LocaPeer client never sends invalid or malformed messages.

- Banned addresses are refused with `403 Forbidden` before the WebSocket
  handshake, and their open connections are dropped.
- A first ban lasts `AUTOBAN_DURATION_MINUTES`; a repeat within 7 days doubles
  it, up to 7 days. Bans are stored in the database, so they survive restarts
  and apply across relay processes.
- Loopback and private addresses are never banned. Behind the Cloudflare
  Tunnel the client address comes from `CF-Connecting-IP` (see
  `TRUST_CF_CONNECTING_IP`); if that is off, every client shares the
  `cloudflared` address, and banning it would cut everyone off.
- The administrator panel's **Bans** tab lists active bans, can unban an
  address and holds the firewall block list settings. The auto-ban rules are
  under **Settings → Access**.

### Firewall block list

Active bans are served as plain text, one IP per line, at
`http://<host>:<ADMIN_PORT>/api/banlist.txt` (add `?token=...` if
`BANLIST_TOKEN` is set). In OPNsense, add a **URL Table (IPs)** alias under
**Firewall → Aliases** with that URL and a refresh interval, then block it on
WAN. Traffic arriving through the Cloudflare Tunnel never reaches the firewall
directly, so this only blocks traffic that reaches your network without the
tunnel; the relay itself refuses banned addresses either way.

<a id="admin-panel"></a>

## Administrator panel

The relay ships with a small administrator panel for editing runtime settings
and watching live stats. It runs on its own HTTP port (`ADMIN_PORT`, default
8080) and is **intended for internal/LAN access only** - publish it on your
host and never route it through the Cloudflare tunnel or a public reverse
proxy. With Docker it is published on the host automatically:

```bash
docker compose up -d
# then open http://<your-host-ip>:8080
```

What you can do:

- **Edit limits** (connections, per-IP caps, rate limits, event/query caps,
  ping interval) - changes apply immediately, no restart.
- **Manage the Cloudflare tunnel token** - saving it writes `tunnel.env`
  next to the database; the bundled cloudflared container notices the change
  and restarts the connector within a few seconds.
- **Update the cloudflared connector** - the panel shows the version the
  connector is running and the latest Cloudflare release, downloads a newer
  one after checking the SHA-256 digest GitHub publishes, and the tunnel
  container restarts on it within a few seconds. If the image's bundled
  connector is newer than an installed release, the bundled one keeps running,
  so an image bump never silently downgrades cloudflared; `Use Image Default`
  removes an installed release and returns to the bundled binary. No Docker
  access is involved.
- **Watch live stats** - active/peak connections, per-IP connection counts,
  events stored, database size, uptime, tunnel status, updated instantly
  via Server-Sent Events (no polling).
- **Configure relay identity (NIP-11)** - set name, description, and
  contact info returned in relay information responses.
- **Set event retention** - automatically prune events older than N days
  (or keep forever by default).
- **Rotate the administrator credentials** - change the panel username and
  password under Settings → Account; the old password stops
  working at once, and any live stats stream opened with it is closed.
- **Review the audit log** (under **Activity**, beside the relay logs) - logins (success and failure), bans, settings
  changes, credential changes and connector updates, newest first, 50 per
  page. Only the most recent 1,000 entries are kept.

First run: the first time you open the panel it asks you to create the
administrator username and password. The credentials are stored
(scrypt-hashed with a per-account salt) in the relay database - nothing
sensitive lives in `.env`. After that, every panel visit requires the login,
and you can change the username and password at any time under
**Settings → Account**. Usernames are 3–64 characters and
cannot contain a colon. Passwords are 8–200 characters and may contain colons.
The browser retains the login across reloads in the same tab until you log out
or close the tab.

Settings save when you leave a field or change a switch. A rejected value is
marked beside the field. You can correct it in place or use **Retry unsaved
settings** after a connection problem. A switch the relay refuses returns to its
previous position.

Each page has its own address (for example `http://<host>:8080/#settings/limits`), so
reload, bookmarks and the browser's back button work.

Open **Activity → Relay Logs** for the most recent 100 warnings and errors from the relay
process. The panel retains short summaries in memory and clears them on
restart. For full diagnostics or Cloudflare Tunnel logs, use
`docker compose --profile tunnel logs relay cloudflared`.

Open **Activity → Audit Log** for the events the authenticated `GET /api/audit` endpoint
returns: logins, bans, settings changes, credential changes and connector
updates, newest first, 50 per page. The table is capped at 1,000 entries;
older entries are pruned as new ones are written, so it cannot grow without
bound.

Security notes:

- The panel is plain HTTP, so only use it across your trusted LAN and never
  publish the port through the tunnel or a public proxy.
- Responses are served with a strict Content-Security-Policy (per-request
  nonce, no `unsafe-inline`), no-store caching, and anti-framing and
  referrer-leak headers.
- Settings and the administrator credentials are stored in the `settings`
  table of the relay database; when multiple relay processes share a
  database, edits propagate to the others within about a minute.
- A shared SQLite database shares stored history, quotas, and connection
  accounting. Live WebSocket events are delivered within the publishing
  process. Use one relay process per endpoint for complete live delivery.
- The panel is served by the relay process; if the administrator port is
  already in use, the relay logs a warning and keeps running without the panel.

## Running without Docker

**Requirements:** Node.js 24+

```bash
npm install
npm run build
npm start
```

For development with live reload:

```bash
npm run dev
```

## Testing

The integration suite boots a real relay on `ws://localhost:7899` (override
with `TEST_PORT`) and exercises malformed REQ/EVENT payloads, signature and
ID verification, duplicates, and subscription round-trips:

```bash
npm test
```

The suite uses Node's built-in test runner (`node --test`) and requires no
additional dependencies. Test databases are created in `test/.tmp/` and
cleaned up after each run.

## Prometheus metrics

The administrator server exposes `GET /metrics` for Prometheus on the admin
listener. With the default settings it accepts requests without credentials.
Set `METRICS_TOKEN` to require a bearer token, or set `METRICS_ENABLED=0`
to disable the endpoint. It returns the following gauges and counters.

- `relay_connections` - active WebSocket connections across every relay
  process sharing the database
- `relay_connections_seen_max` - peak concurrent connections across those
  processes
- `relay_events_total` - total events stored in the database
- `relay_bans_active` - IP addresses currently banned
- `relay_ws_send_buffer_bytes` - bytes queued in WebSocket send buffers,
  summed across every relay process; a sustained value near the high-water
  mark means a client is not reading
- `relay_req_retained_bytes` - bytes of stored events held in
  fetched-but-unsent REQ pages, summed across every relay process; bounded per
  connection and split between its paused subscriptions. A client that stops
  reading during a catch-up shows up here, because the relay waits for it to
  answer a ping after every 256 KB or so of stored events
- `relay_tunnel_configured` - 1 when a tunnel token is saved
- `relay_tunnel_connected` - 1 only while the connector's readiness endpoint
  reports the tunnel connected; a saved token is not enough
- `relay_tunnel_info{version}` - the cloudflared version the connector reports
  running
- `relay_tunnel_last_error_timestamp_seconds` - when the connector last logged
  an error, or 0; the error text is shown in the dashboard rather than as a
  metric label
- `relay_db_size_bytes` - database file size
- `relay_db_free_pages` - free pages in the database file that maintenance can
  return to the filesystem
- `relay_db_free_bytes` - bytes held in those free pages
- `relay_db_reclaimed_bytes_total` - bytes returned to the filesystem by
  maintenance since startup
- `relay_uptime_seconds` - relay uptime

Connections and their per-IP split are read from the shared lease table. Each
relay process also publishes its send-buffer and retained-page totals once a
second, so a panel served by one process shows the whole fleet; those two
gauges can lag by up to a second for connections held by another process.

Example Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: locapeer-relay
    static_configs:
      - targets: ['192.168.10.108:8080']
    metrics_path: /metrics
    # Add this block when METRICS_TOKEN is configured.
    # authorization:
    #   credentials_file: /etc/prometheus/secrets/locapeer-relay-token
```

## Updating

Your event database persists across updates (it lives in the `relay-data`
Docker volume, or in the `DB_PATH` file when running without Docker), so
these steps upgrade the code without losing stored events. Schema changes are
migrated automatically on startup: the version is tracked in
`PRAGMA user_version`, each upgrade runs in a transaction, and values added to
existing rows are backfilled in the background while the relay serves traffic.
Take a [backup](#backing-up-the-database) before updating as usual.

### With Docker

For the default stack:

```bash
cd /opt/locapeer-relay
git pull --ff-only
docker compose build --pull
docker compose up -d
```

Use the same profile and Compose files your deployment already uses for both
commands. For example, if your tunnel uses the loopback-only admin override:

```bash
cd /opt/locapeer-relay
git pull --ff-only
docker compose -f docker-compose.yml -f compose.tunnel-only.yml --profile tunnel build --pull
docker compose -f docker-compose.yml -f compose.tunnel-only.yml --profile tunnel up -d
```

If your tunnel uses only the base Compose file, keep `--profile tunnel` and
omit the `-f` options. Building with `--pull` refreshes the base images before
Compose recreates services whose images changed. To reclaim disk afterwards:

```bash
docker image prune -f
```

### Without Docker

```bash
cd locapeer-relay
git pull
npm install       # pick up any new dependencies
npm run build
npm start         # or restart your service (systemd, pm2, etc.)
```

> **Note:** Signature verification applies only to events received after the
> update. Events already stored from a previous version are not re-validated.

## Maintenance

### Database size

Retention deletes events in batches, and the space they used is reclaimed
automatically: the relay checkpoints the write-ahead log and frees deleted
pages in small batches every hour, and again right after a retention prune, so
neither the WAL nor the database file keeps growing with deleted data. Kind-5
deletion events are kept regardless of `RETENTION_DAYS`, so a deleted event
stays deleted and cannot be republished after its tombstone would otherwise
have aged out. The administrator panel shows the reclaimable space and the bytes
reclaimed since startup, and `/metrics` exposes `relay_db_free_pages`,
`relay_db_free_bytes` and `relay_db_reclaimed_bytes_total`.

Databases created by older versions are converted to incremental auto-vacuum
on the first start after updating. That conversion needs one `VACUUM`, which
can take a while on a large database; it runs before the relay accepts
connections, and later starts reclaim space incrementally.

### Backing up the database

The relay ships `scripts/backup.sh`, which uses better-sqlite3's online
backup API inside the running container. It copies a consistent snapshot to
the host and removes the container's temporary copy. An interrupted copy
does not publish a backup in the destination directory.

```bash
./scripts/backup.sh            # writes ./backups/relay-<timestamp>.db
BACKUP_DIR=/mnt/backups ./scripts/backup.sh   # custom location
KEEP=14 ./scripts/backup.sh    # keep 14 backups instead of the default 7
```

Backups go to `backups/` (git-ignored) and are pruned to the newest `KEEP`
(default 7). Copy them off the box regularly - a cron job plus rclone or
syncthing is enough. The `relay-data` volume is the only place events live,
so a backup on a second disk (or machine) is what actually protects you.

#### Scheduled backups and failure alerts

On the deployment host, use an existing scheduler and set `BACKUP_DIR` to a
separate disk or mounted backup destination. For example, with cron and a
working mail transport, edit the crontab of a user who can run Docker:

```cron
MAILTO=relay-ops@example.com
PATH=/usr/local/bin:/usr/bin:/bin
15 3 * * * output=$(BACKUP_DIR=/mnt/relay-backups KEEP=14 /opt/locapeer-relay/scripts/backup.sh 2>&1) || { echo "LocaPeer-Relay backup failed"; echo "$output"; exit 1; }
```

Use your monitoring system if cron mail is unavailable. Alert on a failed job
or a backup older than the schedule permits, and periodically test a restore.
The backup script honors `COMPOSE_FILE` when supplied to the scheduled job.

### Restoring a backup

1. Stop every relay process that uses this volume, for example with `docker compose stop relay`.
2. Replace the database in the volume. With a named volume, run a one-off
   container to copy the file in:

   ```bash
   docker run --rm -v locapeer-relay_relay-data:/data \
     -v "$(pwd)/backups:/backup:ro" alpine \
     sh -c 'cp /backup/relay-<timestamp>.db /data/relay.db.restore &&
       rm -f /data/relay.db-wal /data/relay.db-shm &&
       mv /data/relay.db.restore /data/relay.db'
   ```

3. Start it again: `docker compose start relay`.

The relay opens the restored database in WAL mode and applies any missing schema migrations.

### Health checks

`docker compose ps` shows the relay's health status - the container runs a
healthcheck that probes `GET /api/health` on the administrator port. The
endpoint is unauthenticated (it is LAN-only and also useful for uptime
monitors) and reports `ok`, the version, live connection count, and stored
events.

<a id="admin-login-protection"></a>

### Administrator login protection

The administrator API throttles failed logins per IP: 5 failures within 10
minutes lock that IP out for 15 minutes (a 429 with `Retry-After`). Successful
logins reset the counter.

## Reverse proxy with HAProxy (recommended)

If you are using OPNsense HAProxy for TLS termination, configure your backend to forward to `<server-ip>:7777` with plain `ws://`. HAProxy handles `wss://` on port 443 and passes plain WebSocket traffic through to the relay.

Key HAProxy backend settings for WebSocket:
- `timeout tunnel 3600s` - keeps long-lived WebSocket connections alive
- `timeout server 3600s` - matches tunnel timeout
- `http-reuse safe`
- HTTP/2 disabled

## Reverse proxy with nginx (HTTPS / WSS)

Alternatively, add a server block to your nginx config:

```nginx
server {
    listen 443 ssl;
    server_name relay.daygle.net;

    ssl_certificate     /etc/letsencrypt/live/relay.daygle.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/relay.daygle.net/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:7777;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "Upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 3600s;
    }
}
```

Obtain a certificate with Certbot:

```bash
certbot --nginx -d relay.daygle.net
```

## Cloudflare Tunnel (optional)

Instead of (or in addition to) a reverse proxy, you can expose the relay
through a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/):
no port forwarding, no public origin IP, and free TLS at Cloudflare's edge.
Cloudflare proxies WebSockets on all plans, so `wss://` works out of the box.

1. Move `daygle.net` DNS to Cloudflare (proxied records require Cloudflare
   to be the authoritative nameserver).
2. In the Cloudflare dashboard go to **Zero Trust → Networks → Tunnels →
   Create a tunnel**, choose the **Cloudflared** connector type, and copy the
   tunnel token.
3. Add the public hostname `relay.daygle.net` with service type **HTTP** and
   URL `http://relay:7777` - cloudflared reaches the relay by service name
   over Docker's internal network; the tunnel and the edge handle `wss://`.
4. Give cloudflared the token. Two ways:

   - **Preferred:** save it in the [administrator panel](#admin-panel)
     (Settings → Tunnel). The relay writes it to `tunnel.env` in
     the data volume, and the bundled `cloudflared` container re-reads that
     file and restarts the connector within a few seconds - no command
     needed. Restarting the container yourself still works, and is required
     if you run cloudflared outside this Compose file. Changing the token
     briefly drops the tunnel's connections while the connector reconnects.

   - Or put it in `.env` as a first-boot fallback (see `.env.example`):

     ```bash
     TUNNEL_TOKEN=your-tunnel-token
     ```

5. Start the stack with the tunnel profile:

   ```bash
   docker compose --profile tunnel up -d
   ```

Notes:

- The connector can be updated from the panel (**Settings → Tunnel →
  Cloudflare Connector**). The release is downloaded into the `connector-data` volume
  only after its SHA-256 digest matches the one Cloudflare publishes on GitHub;
  the tunnel container then restarts on it, so no `docker compose` command and
  no Docker access are needed. Updating drops tunnel connections for a few
  seconds. Rebuilding the cloudflared image remains the way to change the
  pinned fallback binary, and `Use Image Default` returns to it. While the
  connector has not reported the version it is running, the panel says so
  (with the tunnel state as context) and offers no update, because it cannot
  know whether the image already has the latest release.
- Rebuilding an image does not replace a running container: Compose compares
  the service config, not the image, so `docker compose up -d` keeps the old
  one. After `docker compose build`, recreate the services with
  `docker compose --profile tunnel up -d --force-recreate relay cloudflared`.
  Without it the tunnel keeps running the previous entrypoint, which never
  writes its report to `/connector` - the connector then looks silent in the
  panel and panel-installed releases are never executed.
- The dashboard reports the tunnel's real state: **Connected** only while
  cloudflared's `/ready` endpoint answers, the version the connector reports
  running, and the last error it logged. A saved token alone never shows as
  connected. The check reads the connector's local metrics listener
  (`--metrics 0.0.0.0:20241`, set by compose and never published); a connector
  started without it shows as disconnected, with that as the reason.
- The panel needs outbound HTTPS to `api.github.com` and `github.com` when you
  check for or install a release; without it the rest of the panel works and
  the connector keeps its current version.
- Cloudflare closes WebSocket connections that are idle for roughly 100
  seconds. The relay sends ping frames every `WS_PING_INTERVAL_MS`
  (default 75s) to keep connections alive through the tunnel.
- If the tunnel is your only public entry point, remove the `ports:` mapping
  from the `relay` service so port 7777 is not exposed on your LAN, and you
  can remove the relay backend from HAProxy.
- Clients connect exactly as before: `wss://relay.daygle.net`.

## Supported NIPs

| NIP | Description |
|---|---|
| [01](https://github.com/nostr-protocol/nips/blob/master/01.md) | Basic protocol flow (EVENT, REQ, CLOSE, NOTICE, EOSE, OK) |
| [09](https://github.com/nostr-protocol/nips/blob/master/09.md) | Event deletion (kind 5) by `e` id and by `a` address for replaceable and addressable events, scoped to the deleting author |
| [11](https://github.com/nostr-protocol/nips/blob/master/11.md) | Relay information document (`Accept: application/nostr+json`) |
| [40](https://github.com/nostr-protocol/nips/blob/master/40.md) | Expiration timestamp: expired events are rejected at ingestion, never served, and removed by maintenance |
| [42](https://github.com/nostr-protocol/nips/blob/master/42.md) | Authentication: for private relay mode, and to read gift wraps addressed to the proved key |

## LocaPeer event kinds

The relay accepts Nostr event kinds 0–65535 and applies the standard storage
rules for each kind. LocaPeer publishes only gift wraps: kind 1059, and kind
21059 for typing indicators and live-view requests, which the relay forwards
without storing. Each one carries a single application event, sealed and
encrypted for one recipient, so the relay sees only the wrap's `p` tag, its
date (blurred by up to an hour), its size and a NIP-40 `expiration` tag (7 days
for location updates, 30 days for messages and control events). The application kinds inside, which the relay never sees,
are:

| Kind | Name |
|---|---|
| 5 | EVENT_DELETION (NIP-09 layout, delivered gift-wrapped to the contact) |
| 1040 | HEARTBEAT |
| 1041 | SOS_ALERT |
| 1042 | TRACK_REQUEST |
| 1043 | TRACK_ACCEPT |
| 1044 | PEER_REMOVED |
| 1045 | PURGE_REQUEST |
| 1046 | MESSAGE_PURGE_REQUEST |
| 1047 | DELIVERY_ACK |
| 1048 | READ_RECEIPT |
| 1049 | SUPERVISED_UNLOCK_REQUEST |
| 1050 | SUPERVISED_UNLOCK_RESPONSE |
| 1051 | DELETE_MY_MESSAGES |
| 1052 | DELETE_MY_LOCATION |
| 1053 | TYPING |
| 1054 | TRACK_DECLINE |
| 1055 | SUPERVISED_REGISTER |
| 1056 | SUPERVISED_REGISTER_ACCEPT |
| 1057 | SUPERVISED_REGISTER_DECLINE |
| 1058 | TRACKING_ALERT |
| 1060 | LIVE_VIEW_REQUEST |
| 1061-1069 | Supervised-mode state changes (invite/response, end, disable, wipe notice, contact add, settings summary) |
| 1070 | MESSAGE_REACTION |
| 1071 | CIRCLE_DISBAND |
| 1072 | SHARING_PAUSED |
| 1073 | MESSAGE_EDIT |
| 1074 | MESSAGE_REPLY |
| 1075 | ENCRYPTED_DM |
| 1076 | CIRCLE_LEAVE |

LocaPeer releases before gift wrapping published these kinds directly, with
ENCRYPTED_DM as 44 and CIRCLE_LEAVE as 1059. They cannot exchange events with
current releases.

Every LocaPeer subscription uses a `#p` tag filter on the recipient's pubkey
with `kinds` (the gift-wrap kinds) and `since`; the relay supports those filters (plus `ids`,
`authors`, `until` and `limit`, with id/author prefixes). Standard Nostr
subscriptions return up to 1,000 stored events. Updated LocaPeer clients page
through the configured catch-up window for messages, location history and
control events. Each page holds at most 24 events. Both the app and relay need
the update to recover more than 1,000 events in one catch-up window.

A paged `REQ` uses one filter with `since`, a single recipient in `#p`, and a
`locapeer_page` object. Send `{}` for the first page. The third field of `EOSE`
is a `locapeer_page` object with a `before` cursor (`created_at` and `id`) for
the next request, or `{}` when the query is exhausted. The cursor is exclusive
and uses both fields so a page boundary can fall inside a single second. The
app falls back to a standard `REQ` result with older relays.

The Android composer limits text to 216 KiB, so its gift wrap stays under the
default 512 KiB `MAX_EVENT_SIZE`; a longer draft is kept so it can be shortened
or sent in parts. A 150 KB image, the largest the app sends, wraps to about
430 KB. Lowering `MAX_EVENT_SIZE` below 512 KiB refuses LocaPeer's largest
messages.

LocaPeer opens a live subscription, a catch-up subscription and a keep-alive
probe on each connection. The defaults for `MAX_SUBS` and `MAX_FILTER_ARRAY`
leave plenty of room. The default `RATE_LIMIT_BURST` of 100 gives the app room to replay its
subscriptions and start sending queued events on reconnect. When a `REQ` is
throttled, the relay closes the socket with code 1013 so the app can retry all
active subscriptions. A throttled `CLOSE` still removes its subscription.

Events dated more than 15 minutes ahead of the relay's clock are rejected with
`invalid: created_at is too far in the future`, so a future timestamp cannot
outrank real events in ordered results or outlive the retention cutoff.

## License

MIT
