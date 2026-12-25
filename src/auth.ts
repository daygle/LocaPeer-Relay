import crypto from 'crypto';
import { getSettingValue, setSettingValue, runInTransaction } from './db';

// The admin account is created on first access to the panel and stored in
// the settings table (never in the environment). The password is hashed
// with scrypt plus a random per-account salt, and can be rotated later from
// the panel.
const KEY_USERNAME = 'ADMIN_USERNAME';
const KEY_HASH = 'ADMIN_HASH';
const SCRYPT_KEYLEN = 64;

// OWASP's minimum scrypt configuration: N=2^17 (128 MiB), r=8, p=1. Node's
// defaults (N=2^14, 16 MiB) are cheap enough that a leaked hash is worth
// attacking; this one costs a few hundred milliseconds and 128 MiB per hash.
// Node caps scrypt at 32 MiB by default, so maxmem has to be raised to fit
// the workspace.
const SCRYPT_MAXMEM = 256 * 1024 * 1024;

interface ScryptParams {
  N: number;
  r: number;
  p: number;
}

const CURRENT_PARAMS: ScryptParams = { N: 2 ** 17, r: 8, p: 1 };

// Hashes written before the parameters were recorded used Node's defaults.
// They still verify, so the upgrade does not lock anyone out, and successful
// logins replace them with a current-cost hash (see verifyAdmin).
const LEGACY_PARAMS: ScryptParams = { N: 16384, r: 8, p: 1 };

function sameParams(a: ScryptParams, b: ScryptParams): boolean {
  return a.N === b.N && a.r === b.r && a.p === b.p;
}

// Successful verifications are cached briefly. The panel authenticates with
// Basic auth on every request, so without this every request would queue a
// ~0.3 s scrypt derivation before it could be answered. The entry records the
// stored hash it was verified against, so rotating the credentials - in this
// process or in another relay process sharing the database - invalidates it
// immediately.
const AUTH_CACHE_TTL_MS = 60_000;
// Keep the cached credentials encrypted with an ephemeral process-local key.
const authCacheKey = crypto.randomBytes(32);

interface VerifiedCache {
  ciphertext: Buffer;
  nonce: Buffer;
  tag: Buffer;
  hash: string;
  expiresAt: number;
}

let verifiedCache: VerifiedCache | null = null;

export function isAdminConfigured(): boolean {
  return Boolean(getSettingValue(KEY_HASH));
}

// Changes whenever the stored administrator credentials change. A live stats
// stream records it when it opens, so a rotation made in another relay process
// also ends streams that were authorised with the old password.
export function adminCredentialsStamp(): string {
  const username = getSettingValue(KEY_USERNAME) ?? '';
  const hash = getSettingValue(KEY_HASH) ?? '';
  return crypto.createHash('sha256').update(username).update('\0').update(hash).digest('hex');
}

export interface SetupError {
  field: string;
  message: string;
}

// A full derivation queue is a temporary overload rather than bad input, but it
// must not escape as a rejection from a request handler: both account paths
// report it like any other setup error, so the panel shows it to the user.
const BUSY_HASH_ERROR: SetupError = {
  field: 'password',
  message: 'The relay is busy hashing passwords - try again in a moment',
};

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
  } else if (user.includes(':')) {
    errors.push({ field: 'username', message: 'Username cannot contain a colon' });
  }
  if (pass.length < 8 || pass.length > 200) {
    errors.push({ field: 'password', message: 'Password must be 8-200 characters' });
  }
  return { user, pass, errors };
}

// scrypt runs on the libuv threadpool, so hashing never blocks the relay's
// event loop - but it is memory-hard: one derivation at N=2^17 holds ~128 MiB
// while it runs. Exactly one may run at a time, so a burst can add one hash
// worth of RSS (~128 MiB) to the relay instead of stacking several into
// hundreds of MiB on a small host. Requests beyond that wait in a short queue,
// and past the queue they are refused - a wrong password should cost nothing
// extra. One slot is also all the throughput this needs: there is one
// administrator, and successful verifications are cached for 60 s.
//
// This queue is the single admission limit for password work: logins, first-run
// setup and credential rotation all hash through it, so no caller needs a
// concurrency cap of its own to keep memory bounded.
const SCRYPT_CONCURRENCY = 1;
const SCRYPT_QUEUE_LIMIT = 8;

// A derivation the queue sheds says nothing about the password, so it must be
// distinguishable from a wrong one: otherwise an overloaded relay would count
// innocent attempts against the login rate limit.
export class HashQueueFullError extends Error {
  constructor() {
    super('Too many concurrent password hashes');
    this.name = 'HashQueueFullError';
  }
}

// 'ok' for the right credentials, 'denied' for the wrong ones, 'busy' when the
// hash queue was full and the password was never checked.
export type VerifyResult = 'ok' | 'denied' | 'busy';

let scryptActive = 0;
const scryptWaiting: Array<() => void> = [];

function acquireScryptSlot(): Promise<void> {
  if (scryptActive < SCRYPT_CONCURRENCY) {
    scryptActive += 1;
    return Promise.resolve();
  }
  if (scryptWaiting.length >= SCRYPT_QUEUE_LIMIT) {
    return Promise.reject(new HashQueueFullError());
  }
  // The releasing derivation hands its slot straight to the waiter, so
  // scryptActive stays correct while the waiter resumes.
  return new Promise<void>((resolve) => scryptWaiting.push(resolve));
}

function releaseScryptSlot(): void {
  const next = scryptWaiting.shift();
  if (next) next();
  else scryptActive -= 1;
}

async function derive(password: string, salt: string, params: ScryptParams): Promise<Buffer> {
  await acquireScryptSlot();
  try {
    return await new Promise<Buffer>((resolve, reject) => {
      crypto.scrypt(
        password,
        salt,
        SCRYPT_KEYLEN,
        { N: params.N, r: params.r, p: params.p, maxmem: SCRYPT_MAXMEM },
        (err, key) => (err ? reject(err) : resolve(key))
      );
    });
  } finally {
    releaseScryptSlot();
  }
}

// Hash before opening a transaction: scrypt is deliberately slow, and a write
// transaction held for its duration would block the relay's database.
//
// The stored record carries its own parameters (`scrypt$N$r$p$salt$hash`) so
// the cost can be raised again later without locking existing accounts out.
async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = (await derive(password, salt, CURRENT_PARAMS)).toString('hex');
  return `scrypt$${CURRENT_PARAMS.N}$${CURRENT_PARAMS.r}$${CURRENT_PARAMS.p}$${salt}$${hash}`;
}

interface StoredHash {
  params: ScryptParams;
  salt: string;
  hash: string;
}

// A bare `salt$hash` is a hash written before the parameters were recorded;
// it was produced with Node's defaults. The parameters of a `scrypt$...`
// record come from the database, so they are validated before use: a power of
// two for N (which also bounds the memory a corrupted row can demand) and
// small integers for r and p.
function parseStoredHash(stored: string): StoredHash | null {
  const parts = stored.split('$');
  if (parts.length === 6 && parts[0] === 'scrypt') {
    const N = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    const valid =
      Number.isInteger(N) &&
      N >= 2 &&
      N <= CURRENT_PARAMS.N &&
      (N & (N - 1)) === 0 &&
      Number.isInteger(r) &&
      r >= 1 &&
      r <= 16 &&
      Number.isInteger(p) &&
      p >= 1 &&
      p <= 16;
    if (!valid || !parts[4] || !parts[5]) return null;
    return { params: { N, r, p }, salt: parts[4], hash: parts[5] };
  }
  if (parts.length === 2 && parts[0] && parts[1]) {
    return { params: LEGACY_PARAMS, salt: parts[0], hash: parts[1] };
  }
  return null;
}

export async function createAdminAccount(
  username: unknown,
  password: unknown
): Promise<SetupError[]> {
  const { user, pass, errors } = readCredentials(username, password);
  if (errors.length > 0) return errors;

  let stored: string;
  try {
    stored = await hashPassword(pass);
  } catch {
    return [{ ...BUSY_HASH_ERROR }];
  }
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
export async function changeAdminCredentials(
  username: unknown,
  password: unknown
): Promise<SetupError[]> {
  const { user, pass, errors } = readCredentials(username, password);
  if (errors.length > 0) return errors;
  const previousHash = getSettingValue(KEY_HASH);
  if (!previousHash) {
    return [{ field: 'username', message: 'Administrator account not configured' }];
  }

  let stored: string;
  try {
    stored = await hashPassword(pass);
  } catch {
    return [{ ...BUSY_HASH_ERROR }];
  }
  const changed = runInTransaction(() => {
    if (getSettingValue(KEY_HASH) !== previousHash) return false;
    setSettingValue(KEY_USERNAME, user);
    setSettingValue(KEY_HASH, stored);
    return true;
  });
  if (!changed) return [{ field: 'username', message: 'Administrator credentials changed; log in again' }];
  verifiedCache = null;
  return [];
}

function cacheVerification(username: string, password: string, hash: string, now: number): void {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', authCacheKey, nonce);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify([username, password]), 'utf8'), cipher.final()]);
  verifiedCache = { ciphertext, nonce, tag: cipher.getAuthTag(), hash, expiresAt: now + AUTH_CACHE_TTL_MS };
}

function matchesCachedCredentials(entry: VerifiedCache, username: string, password: string): boolean {
  const credentials = Buffer.from(JSON.stringify([username, password]));
  if (entry.ciphertext.length !== credentials.length) {
    credentials.fill(0);
    return false;
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', authCacheKey, entry.nonce);
  decipher.setAuthTag(entry.tag);
  const cached = decipher.update(entry.ciphertext);
  try {
    decipher.final();
    return crypto.timingSafeEqual(cached, credentials);
  } catch {
    return false;
  } finally {
    cached.fill(0);
    credentials.fill(0);
  }
}

export async function verifyAdmin(username: unknown, password: unknown): Promise<VerifyResult> {
  if (typeof username !== 'string' || typeof password !== 'string') return 'denied';

  const storedHash = getSettingValue(KEY_HASH);
  const storedUser = getSettingValue(KEY_USERNAME);
  if (!storedHash || !storedUser) return 'denied';

  const now = Date.now();
  if (
    verifiedCache !== null &&
    verifiedCache.hash === storedHash &&
    verifiedCache.expiresAt > now &&
    matchesCachedCredentials(verifiedCache, username, password)
  ) {
    return 'ok';
  }

  const parsed = parseStoredHash(storedHash);
  if (!parsed) return 'denied';
  const expected = Buffer.from(parsed.hash, 'hex');
  if (expected.length !== SCRYPT_KEYLEN) return 'denied';

  // Compare the username in constant time, and decide only after the password
  // has been derived: answering a wrong username before the ~0.3 s scrypt run
  // would let response time reveal whether a username is correct. This costs
  // no more than a wrong password already does; both go through the same hash
  // queue and count toward the same per-address login lockout.
  const userA = crypto.createHash('sha256').update(username).digest();
  const userB = crypto.createHash('sha256').update(storedUser).digest();
  const userMatches = crypto.timingSafeEqual(userA, userB);

  let given: Buffer;
  try {
    given = await derive(password, parsed.salt, parsed.params);
  } catch (err) {
    // A full queue never checked the password, so report it as overload rather
    // than as a bad credential. Anything else (a row scrypt cannot process)
    // must not unlock the panel.
    return err instanceof HashQueueFullError ? 'busy' : 'denied';
  }
  const passwordMatches = crypto.timingSafeEqual(given, expected);
  if (!userMatches || !passwordMatches) return 'denied';
  const stillCurrent = (): boolean =>
    getSettingValue(KEY_USERNAME) === storedUser && getSettingValue(KEY_HASH) === storedHash;
  if (!stillCurrent()) return 'denied';

  // The password is known now, so an older (cheaper) hash is replaced with one
  // at the current cost without asking for the password again. A failed hash or
  // write only costs the upgrade, not the login: the old record stays valid.
  if (!sameParams(parsed.params, CURRENT_PARAMS)) {
    let cacheHash = storedHash;
    try {
      const upgraded = await hashPassword(password);
      const upgradedCurrent = runInTransaction(() => {
        if (!stillCurrent()) return false;
        setSettingValue(KEY_HASH, upgraded);
        return true;
      });
      // A concurrent credential change requires fresh authentication.
      if (!upgradedCurrent) return 'denied';
      cacheHash = upgraded;
    } catch {
      if (!stillCurrent()) return 'denied';
    }
    cacheVerification(username, password, cacheHash, now);
    return 'ok';
  }

  cacheVerification(username, password, storedHash, now);
  return 'ok';
}
