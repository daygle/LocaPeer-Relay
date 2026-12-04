import crypto from 'crypto';
import { getSettingValue, setSettingValue, runInTransaction } from './db';

// The admin account is created on first access to the panel and stored in
// the settings table (never in the environment). The password is hashed
// with scrypt plus a random per-account salt, and can be rotated later from
// the panel.
const KEY_USERNAME = 'ADMIN_USERNAME';
const KEY_HASH = 'ADMIN_HASH';
const SCRYPT_KEYLEN = 64;

// Successful verifications are cached briefly. The panel authenticates with
// Basic auth on every request, so without this each API call would run scrypt
// synchronously (~50-100 ms) on the relay's event loop. The entry records the
// stored hash it was verified against, so rotating the credentials - in this
// process or in another relay process sharing the database - invalidates it
// immediately.
const AUTH_CACHE_TTL_MS = 60_000;
let verifiedCache: { key: string; hash: string; expiresAt: number } | null = null;

export function isAdminConfigured(): boolean {
  return Boolean(getSettingValue(KEY_HASH));
}

export interface SetupError {
  field: string;
  message: string;
}

// Validate a username/password pair and normalise the username. Shared by the
// first-run setup and by credential rotation so both enforce the same rules.
function readCredentials(
  username: unknown,
  password: unknown
): { user: string; pass: string; errors: SetupError[] } {
  const errors: SetupError[] = [];
  const user = typeof username === 'string' ? username.trim() : '';
  const pass = typeof password === 'string' ? password : '';
  if (user.length < 3 || user.length > 64) {
    errors.push({ field: 'username', message: 'Username must be 3-64 characters' });
  }
  if (pass.length < 8 || pass.length > 200) {
    errors.push({ field: 'password', message: 'Password must be 8-200 characters' });
  }
  return { user, pass, errors };
}

// Hash before opening a transaction: scrypt is deliberately slow, and a write
// transaction held for its duration would block the relay's database.
function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}$${crypto.scryptSync(password, salt, SCRYPT_KEYLEN).toString('hex')}`;
}

export function createAdminAccount(username: unknown, password: unknown): SetupError[] {
  const { user, pass, errors } = readCredentials(username, password);
  if (errors.length > 0) return errors;

  const stored = hashPassword(pass);
  return runInTransaction((): SetupError[] => {
    // Re-checked inside the transaction so two concurrent first-run setups
    // cannot both succeed: the loser would silently take over the account.
    if (getSettingValue(KEY_HASH)) {
      return [{ field: 'username', message: 'Administrator account already configured' }];
    }
    setSettingValue(KEY_USERNAME, user);
    setSettingValue(KEY_HASH, stored);
    return [];
  });
}

// Replace the admin credentials. The caller is already authenticated with the
// current ones, so the old password is not asked for again. Both settings land
// in one transaction, and the verification cache is dropped so the old password
// stops working at once.
export function changeAdminCredentials(username: unknown, password: unknown): SetupError[] {
  const { user, pass, errors } = readCredentials(username, password);
  if (errors.length > 0) return errors;
  if (!isAdminConfigured()) {
    return [{ field: 'username', message: 'Administrator account not configured' }];
  }

  const stored = hashPassword(pass);
  runInTransaction(() => {
    setSettingValue(KEY_USERNAME, user);
    setSettingValue(KEY_HASH, stored);
  });
  verifiedCache = null;
  return [];
}

function cacheKey(username: string, password: string): string {
  return crypto.createHash('sha256').update(`${username}\u0000${password}`).digest('hex');
}

export function verifyAdmin(username: unknown, password: unknown): boolean {
  if (typeof username !== 'string' || typeof password !== 'string') return false;

  const storedUser = getSettingValue(KEY_USERNAME);
  const storedHash = getSettingValue(KEY_HASH);
  if (!storedHash || !storedUser) return false;

  const now = Date.now();
  const key = cacheKey(username, password);
  if (
    verifiedCache !== null &&
    verifiedCache.key === key &&
    verifiedCache.hash === storedHash &&
    verifiedCache.expiresAt > now
  ) {
    return true;
  }

  const [salt, hash] = storedHash.split('$');
  if (!salt || !hash) return false;

  // Compare the username in constant time as well.
  const userA = crypto.createHash('sha256').update(username).digest();
  const userB = crypto.createHash('sha256').update(storedUser).digest();
  if (!crypto.timingSafeEqual(userA, userB)) return false;

  const given = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  const expected = Buffer.from(hash, 'hex');
  const ok = given.length === expected.length && crypto.timingSafeEqual(given, expected);
  if (ok) verifiedCache = { key, hash: storedHash, expiresAt: now + AUTH_CACHE_TTL_MS };
  return ok;
}
