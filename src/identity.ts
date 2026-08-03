/**
 * Tenant identity — the one string everything else is keyed on.
 *
 * Two tenant ids that a human reads as different must never resolve to the
 * same key, and two that resolve to the same key must never be accepted as
 * different tenants. Both directions fail silently if you skip this step,
 * and both are cross-tenant data exposure.
 *
 * The traps, in the order people hit them:
 *
 *   UNICODE NORMALIZATION. `café` typed on a Mac (NFD: e + combining
 *   acute) and `café` typed elsewhere (NFC: é) are different JavaScript
 *   strings. S3 and most filesystems compare bytes, so they are different
 *   keys — but a human, a database with a normalizing collation, and an
 *   SSO provider may all treat them as one tenant. Whichever layer
 *   disagrees is where one tenant reads another's data.
 *
 *   SEPARATORS INSIDE THE ID. A tenant id containing `/` writes into
 *   another tenant's namespace. One containing `..` climbs out of the
 *   prefix entirely.
 *
 *   CASE. `Acme` and `acme` are one tenant to a case-insensitive database
 *   and two to an object store.
 */

export class TenantIdError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TenantIdError';
  }
}

/** Maximum length, so an id cannot blow a storage key's own limit. */
export const MAX_TENANT_ID_LENGTH = 128;

/**
 * The permitted shape, checked case-insensitively against the RAW input.
 *
 * Deliberately narrow and deliberately ASCII. Every character outside this
 * set is one that some layer of the stack normalizes, escapes, or treats
 * as structural — and the cost of guessing wrong is a tenant boundary.
 */
const ASCII_SHAPE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;

/**
 * A tenant id that has been through `canonicalTenantId`.
 *
 * The brand exists so an un-validated string cannot be passed where a
 * tenant id is expected. It costs nothing at runtime and makes the one
 * mistake that matters a compile error.
 */
export type TenantId = string & { readonly __tenantId: unique symbol };

/**
 * Validate and canonicalize.
 *
 * Shape is validated on the raw value first, and only then is case folded.
 * Doing it the other way lets Unicode alias into ASCII — see the note at
 * the check itself.
 */
export function canonicalTenantId(raw: string): TenantId {
  if (typeof raw !== 'string') {
    throw new TenantIdError(`Tenant id must be a string, got ${typeof raw}`);
  }
  const trimmed = raw.trim();

  if (trimmed === '') {
    throw new TenantIdError('Tenant id cannot be empty');
  }
  if (trimmed.length > MAX_TENANT_ID_LENGTH) {
    throw new TenantIdError(
      `Tenant id exceeds ${MAX_TENANT_ID_LENGTH} characters (${trimmed.length})`,
    );
  }

  // Shape is checked on the RAW value, BEFORE any case folding or
  // normalization. Doing it afterwards lets Unicode alias its way into
  // ASCII: U+212A KELVIN SIGN survives NFC unchanged, but `.toLowerCase()`
  // maps it to plain `k` — so `K` would be accepted as tenant `k`, and a
  // principal holding one identifier would be treated as holding the
  // other. Rejecting non-ASCII up front removes the whole class.
  if (!ASCII_SHAPE.test(trimmed)) {
    throw new TenantIdError(
      `Tenant id "${raw}" must match ${ASCII_SHAPE.source} — separators, dots, and ` +
        'non-ASCII characters are rejected because some layer of the stack will ' +
        'normalize, fold, or escape them differently',
    );
  }

  // Only now is case folded. Pure ASCII is unaffected by normalization,
  // so the folded value is already canonical. Folding rather than
  // rejecting matters because a case-insensitive database treats `Acme`
  // and `acme` as one tenant while an object store treats them as two,
  // and that disagreement is the bug.
  return trimmed.toLowerCase() as TenantId;
}

/** Canonicalize without throwing, for validating untrusted input. */
export function tryCanonicalTenantId(raw: string): TenantId | undefined {
  try {
    return canonicalTenantId(raw);
  } catch {
    return undefined;
  }
}

/**
 * Compare two ids for tenant equality.
 *
 * Both sides are canonicalized first. Comparing raw strings is how a
 * check passes for one spelling and fails for another spelling of the
 * same tenant — and, worse, how a check passes for two different tenants
 * that happen to normalize together.
 */
export function sameTenant(a: string, b: string): boolean {
  const left = tryCanonicalTenantId(a);
  const right = tryCanonicalTenantId(b);
  // An id that cannot be canonicalized is not equal to anything, including
  // an identical invalid string. Treating two invalid ids as "the same
  // tenant" would let a malformed id act as a wildcard.
  if (left === undefined || right === undefined) return false;
  return left === right;
}
