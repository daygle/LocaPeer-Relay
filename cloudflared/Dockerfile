# Wrapper around the official cloudflared image so the tunnel token can be
# managed from the relay's admin panel. The stock image is distroless (no
# shell), so we base on Alpine and add an entrypoint that runs cloudflared and
# watches /data/tunnel.env - the file the relay rewrites when the token is
# saved in the admin panel - restarting the connector when it changes. It also
# prefers a connector release the panel installs into /connector (the
# connector-data volume) over the binary pinned below.

# Bumping this base is safe: no packages are installed and the image only uses
# busybox sh and chmod, while cloudflared is copied in and built upstream with CGO_ENABLED=0 -
# a static Go binary, so no musl ABI ties the image to an Alpine release. The
# process runs as numeric uid 65532, so nothing depends on Alpine's user
# database either. 3.25 is the current stable series (3.25.0, 2026-12-03); pin
# 3.24 instead if you would rather stay on the branch with point releases
# behind it - nothing else needs to change.
FROM alpine:3.25

# Pinned to the current stable release (2026-12-03) rather than :latest, so a
# rebuild is reproducible and moving to a new connector version is a deliberate
# change. Bump it against https://github.com/cloudflare/cloudflared/releases
# (the binary has lived at /usr/local/bin/cloudflared in every release so far);
# :latest pointed at this same tag when it was pinned.
COPY --from=cloudflare/cloudflared:2026.12.0 /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh

# Same nonroot uid the stock image runs as, so it can read tunnel.env when
# the relay chowns the file to 65532.
USER 65532:65532

ENTRYPOINT ["/entrypoint.sh"]
