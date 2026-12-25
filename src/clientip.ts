import { IncomingMessage } from 'http';
import net from 'net';
import { settings } from './settings';

// Behind a Cloudflare Tunnel (or any local reverse proxy) every connection
// arrives from the proxy's address, so per-IP limits would lump all clients
// together. Cloudflare passes the real client address in CF-Connecting-IP.
//
// The header is only trusted when the direct peer is a loopback or private
// address, i.e. a proxy on this host or network such as the cloudflared
// container. A client connecting straight from the internet has a public
// address, so it can't spoof its identity by sending the header itself.

// Loopback and private ranges. net.BlockList matches IPv6 forms (compressed,
// full and IPv4-mapped) correctly, unlike a prefix regex.
const PRIVATE_RANGES = new net.BlockList();
PRIVATE_RANGES.addSubnet('127.0.0.0', 8, 'ipv4');
PRIVATE_RANGES.addSubnet('10.0.0.0', 8, 'ipv4');
PRIVATE_RANGES.addSubnet('172.16.0.0', 12, 'ipv4');
PRIVATE_RANGES.addSubnet('192.168.0.0', 16, 'ipv4');
PRIVATE_RANGES.addAddress('::1', 'ipv6');
PRIVATE_RANGES.addSubnet('fc00::', 7, 'ipv6');

function stripMappedPrefix(addr: string): string {
  return addr.toLowerCase().startsWith('::ffff:') && net.isIPv4(addr.slice(7)) ? addr.slice(7) : addr;
}

export function isPrivateAddress(raw: string): boolean {
  const addr = stripMappedPrefix(raw);
  if (net.isIPv4(addr)) return PRIVATE_RANGES.check(addr, 'ipv4');
  if (net.isIPv6(addr)) return PRIVATE_RANGES.check(addr, 'ipv6');
  return false;
}

let lastProxyList: string | undefined;
let trustedProxies = new net.BlockList();

// Settings validation rejects bad entries, but the list may still (for
// example after a manual database edit) contain an entry the runtime rejects.
// Skip those instead of letting an upgrade handler throw.
function buildTrustedProxies(list: string): net.BlockList {
  const next = new net.BlockList();
  for (const entry of list.split(/[\s,]+/)) {
    const parts = entry.split('/');
    if (parts.length > 2) continue;
    const [address, prefix] = parts;
    const version = net.isIP(address);
    if (!version) continue;
    const family = version === 4 ? 'ipv4' : 'ipv6';
    try {
      if (prefix === undefined) {
        next.addAddress(address, family);
      } else {
        // Number('') is 0, which would turn "10.0.0.0/" into "every address".
        const bits = /^\d+$/.test(prefix) ? Number(prefix) : -1;
        const maxBits = version === 4 ? 32 : 128;
        if (!Number.isInteger(bits) || bits < 0 || bits > maxBits) continue;
        next.addSubnet(address, bits, family);
      }
    } catch {
      // Ignore an entry the runtime rejects; the rest of the list still works.
    }
  }
  return next;
}

function isTrustedProxy(peer: string): boolean {
  const list = settings.getString('TRUSTED_PROXY_CIDRS');
  if (!list) return isPrivateAddress(peer);
  if (list !== lastProxyList) {
    trustedProxies = buildTrustedProxies(list);
    lastProxyList = list;
  }
  const address = stripMappedPrefix(peer);
  if (net.isIPv4(address)) {
    if (trustedProxies.check(address, 'ipv4')) return true;
    // Also honour an IPv4-mapped entry written in the list.
    return peer !== address && net.isIPv6(peer) && trustedProxies.check(peer, 'ipv6');
  }
  return net.isIPv6(address) && trustedProxies.check(address, 'ipv6');
}

export function getClientIp(req: IncomingMessage): string {
  const peer = req.socket.remoteAddress ?? 'unknown';
  if (settings.getInt('TRUST_CF_CONNECTING_IP') !== 1 || !isTrustedProxy(peer)) {
    return peer;
  }
  const header = req.headers['cf-connecting-ip'];
  const value = (Array.isArray(header) ? header[0] : header)?.trim();
  return value && net.isIP(value) ? stripMappedPrefix(value) : peer;
}
