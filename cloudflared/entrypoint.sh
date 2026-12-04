#!/bin/sh
# Prefer the tunnel token written by the relay's admin panel (tunnel.env in
# the shared data volume); fall back to the container environment
# (TUNNEL_TOKEN from .env) for first boot before a token is saved.
if [ -f /data/tunnel.env ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      TUNNEL_TOKEN=*) TUNNEL_TOKEN=${line#TUNNEL_TOKEN=}; export TUNNEL_TOKEN; break ;;
    esac
  done < /data/tunnel.env
fi
exec /usr/local/bin/cloudflared --no-autoupdate "$@"
