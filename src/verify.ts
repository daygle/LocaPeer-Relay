import { createHash } from 'crypto';
import { schnorr } from '@noble/curves/secp256k1.js';
import { hexToBytes } from '@noble/curves/utils.js';
import { NostrEvent } from './types';

// NIP-01 event serialization: the event id is the sha256 of this JSON array.
export function serializeEvent(event: NostrEvent): string {
  return JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
}

export function verifyEventId(event: NostrEvent, serialized?: string): boolean {
  const hash = createHash('sha256').update(serialized ?? serializeEvent(event)).digest('hex');
  return hash === event.id;
}

export function verifySignature(event: NostrEvent): boolean {
  try {
    return schnorr.verify(hexToBytes(event.sig), hexToBytes(event.id), hexToBytes(event.pubkey));
  } catch {
    return false;
  }
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;

// Lowercase 64-char hex: event ids, public keys and cursor ids.
export function isHex64(value: unknown): value is string {
  return typeof value === 'string' && HEX64.test(value);
}

// NIP-40: the first "expiration" tag carries a unix timestamp. A malformed
// value is ignored, as the NIP allows, so a bad tag cannot make an event
// un-storable. Only a plain decimal timestamp counts: Number('') and
// Number(' ') are 0, and Number('0x10') or Number('1e3') are not NIP-40 values.
export function expirationOf(tags: string[][]): number | null {
  for (const tag of tags) {
    if (tag[0] !== 'expiration' || tag.length < 2) continue;
    if (!/^\d+$/.test(tag[1])) return null;
    const value = Number(tag[1]);
    return Number.isSafeInteger(value) ? value : null;
  }
  return null;
}

export function validateEvent(event: unknown): event is NostrEvent {
  if (typeof event !== 'object' || event === null) return false;
  const e = event as Record<string, unknown>;
  if (
    !isHex64(e.id) ||
    !isHex64(e.pubkey) ||
    typeof e.created_at !== 'number' || !Number.isInteger(e.created_at) || e.created_at < 0 ||
    // NIP-01 defines kind as a 16-bit unsigned integer; LocaPeer rejects
    // anything outside 0..65535, so accepting it here would only store events
    // its own clients refuse to read.
    typeof e.kind !== 'number' || !Number.isInteger(e.kind) || e.kind < 0 || e.kind > 65535 ||
    typeof e.content !== 'string' ||
    typeof e.sig !== 'string' || !HEX128.test(e.sig)
  ) {
    return false;
  }

  if (!Array.isArray(e.tags)) return false;
  for (const tag of e.tags) {
    if (!Array.isArray(tag) || tag.length === 0) return false;
    for (const item of tag) {
      if (typeof item !== 'string') return false;
    }
  }
  return true;
}
