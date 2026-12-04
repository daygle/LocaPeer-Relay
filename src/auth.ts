import crypto from 'crypto';
import { getSettingValue, setSettingValue, runInTransaction } from './db';

// The admin account is created on first access to the panel and stored in
// the settings table (never in the environment). The password is hashed
// with scrypt plus a random per-account salt.
const KEY_USERNAME = 'ADMIN_USERNAME';
const KEY_HASH = 'ADMIN_HASH';
const SCRYPT_KEYLEN = 64;

export function isAdminConfigured(): boolean {
  return Boolean(getSettingValue(KEY_HASH));
}

export interface SetupError {
  field: string;
  message: string;
}

export function createAdminAccount(username: unknown, password: unknown): SetupError[] {
  const errors: SetupError[] = [];
  const user = typeof username === 'string' ? username.trim() : '';
  const pass = typeof password === 'string' ? password : '';
  if (user.length < 3 || user.length > 64) {
    errors.push({ field: 'username', message: 'Username must be 3-64 characters' });
  }
  if (pass.length < 8 || pass.length > 200) {
    errors.push({ field: 'password', message: 'Password must be 8-200 characters' });
  }
  if (errors.length > 0) return errors;

  const salt = crypto.randomBytes(16).toString('hex');
  // Hash before opening the transaction: scrypt is deliberately slow, and a
  // write transaction held for its duration would block the relay's database.
  const hash = crypto.scryptSync(pass, salt, SCRYPT_KEYLEN).toString('hex');
  return runInTransaction((): SetupError[] => {
    // Re-checked inside the transaction so two concurrent first-run setups
    // cannot both succeed: the loser would silently take over the account.
    if (getSettingValue(KEY_HASH)) {
      return [{ field: 'username', message: 'Admin account already configured' }];
    }
    setSettingValue(KEY_USERNAME, user);
    setSettingValue(KEY_HASH, `${salt}$${hash}`);
    return [];
  });
}

// Successful verifications are cached briefly. The panel authenticates with
// Basic auth on every request, so without this each API call would run scrypt
// synchronously (~50-100 ms) on the relay's event loop. The key is a hash of the
// presented credentials, so a wrong password is never served from the cache, and
// the account cannot change once it exists (a new one is only created while
// none does).
const AUTH_CACHE_TTL_MS = 60_000;
const AUTH_CACHE_MAX_ENTRIES = 64;
const verifiedCredentials = new Map<string, number>();

function cacheKey(username: string, password: string): string {
  return crypto.createHash('sha256').update(`${username}\u0000${password}`).digest('hex');
}

export function verifyAdmin(username: unknown, password: unknown): boolean {
  if (typeof username !== 'string' || typeof password !== 'string') return false;
  const key = cacheKey(username, password);
  const now = Date.now();
  if ((verifiedCredentials.get(key) ?? 0) > now) return true;

  const storedUser = getSettingValue(KEY_USERNAME);
  const storedHash = getSettingValue(KEY_HASH);
  if (!storedHash || !storedUser) return false;

  const [salt, hash] = storedHash.split('$');
  if (!salt || !hash) return false;

  // Compare the username in constant time as well.
  const userA = crypto.createHash('sha256').update(username).digest();
  const userB = crypto.createHash('sha256').update(storedUser).digest();
  if (!crypto.timingSafeEqual(userA, userB)) return false;

  const given = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  const expected = Buffer.from(hash, 'hex');
  const ok = given.length === expected.length && crypto.timingSafeEqual(given, expected);
  if (ok) {
    if (verifiedCredentials.size >= AUTH_CACHE_MAX_ENTRIES) verifiedCredentials.clear();
    verifiedCredentials.set(key, now + AUTH_CACHE_TTL_MS);
  }
  return ok;
}
