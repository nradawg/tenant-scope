/**
 * Storage keys that cannot collide across tenants.
 *
 * The layout everyone writes first is `tenants/{id}/{...}`, and it has a
 * bug that only shows up once you have a tenant whose id is a prefix of
 * another's:
 *
 *   tenant "a"   → tenants/a/report.pdf
 *   tenant "ab"  → tenants/ab/report.pdf
 *
 *   list(prefix: "tenants/a")  →  BOTH
 *
 * Every object store's list operation is a raw string prefix scan. Tenant
 * `a` enumerating its own objects gets tenant `ab`'s as well, and the
 * usual "add the tenant to the prefix" instinct is exactly what produced
 * it. The fix is that a prefix used for listing must ALWAYS end at a
 * delimiter, which is why `prefixFor` exists separately from `keyFor`.
 *
 * The second rule: every segment is validated, never escaped. Escaping is
 * reversible in principle and lossy in practice — two different segments
 * can escape to the same string unless the encoding is injective, and
 * proving that for a hand-rolled encoder is harder than refusing the
 * input.
 */

import { canonicalTenantId, type TenantId } from './identity.js';

export class KeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KeyError';
  }
}

export const DELIMITER = '/';

/** Path segments must be plain. See the note about escaping above. */
const SAFE_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/** Segment length cap, so a key cannot exceed a store's own limit. */
export const MAX_SEGMENT_LENGTH = 255;

/**
 * Validate one path segment.
 *
 * `.` and `..` are rejected explicitly rather than left to the regex: the
 * pattern above happens to allow them, and they are the two segments that
 * climb out of the tenant prefix.
 */
export function safeSegment(segment: string, label = 'segment'): string {
  if (typeof segment !== 'string') {
    throw new KeyError(`${label} must be a string, got ${typeof segment}`);
  }
  const normalized = segment.normalize('NFC');
  if (normalized === '') throw new KeyError(`${label} cannot be empty`);
  if (normalized.length > MAX_SEGMENT_LENGTH) {
    throw new KeyError(`${label} exceeds ${MAX_SEGMENT_LENGTH} characters`);
  }
  if (normalized === '.' || normalized === '..') {
    throw new KeyError(`${label} "${segment}" would traverse out of the tenant prefix`);
  }
  if (!SAFE_SEGMENT.test(normalized)) {
    throw new KeyError(
      `${label} "${segment}" must match ${SAFE_SEGMENT.source} — ` +
        'separators and non-ASCII characters are rejected rather than escaped, ' +
        'because a non-injective encoding lets two segments collide',
    );
  }
  return normalized;
}

export interface KeyLayout {
  /** Leading namespace, e.g. `tenants`. */
  root?: string;
}

function rootOf(layout: KeyLayout | undefined): string {
  return safeSegment(layout?.root ?? 'tenants', 'root');
}

/**
 * The key for one object owned by a tenant.
 *
 * Every segment is validated, so a filename of `../../etc/passwd` is an
 * error rather than a path that resolves outside the tenant.
 */
export function keyFor(tenantId: string, segments: string[], layout?: KeyLayout): string {
  const tenant = canonicalTenantId(tenantId);
  if (segments.length === 0) {
    throw new KeyError('A key needs at least one segment beyond the tenant');
  }
  const parts = segments.map((segment, index) => safeSegment(segment, `segment[${index}]`));
  return [rootOf(layout), tenant, ...parts].join(DELIMITER);
}

/**
 * The prefix for listing a tenant's objects.
 *
 * ALWAYS ends with the delimiter. Without it, listing tenant `a` returns
 * tenant `ab`'s objects too — the single most common multi-tenant storage
 * bug, and one that no amount of testing with tenant ids like `acme` and
 * `globex` will ever surface.
 */
export function prefixFor(tenantId: string, segments: string[] = [], layout?: KeyLayout): string {
  const tenant = canonicalTenantId(tenantId);
  const parts = segments.map((segment, index) => safeSegment(segment, `segment[${index}]`));
  return `${[rootOf(layout), tenant, ...parts].join(DELIMITER)}${DELIMITER}`;
}

export interface ParsedKey {
  tenantId: TenantId;
  segments: string[];
}

/**
 * Recover the tenant from a key.
 *
 * Used to check that an object a caller asked for is one they own. It
 * refuses anything it cannot parse unambiguously rather than guessing,
 * because "I could not tell whose this is" must never resolve to "yours".
 */
export function parseKey(key: string, layout?: KeyLayout): ParsedKey | undefined {
  if (typeof key !== 'string' || key === '') return undefined;
  // A key with an empty segment (`a//b`) or a trailing delimiter is not
  // one this module produced, and a lenient parse would let a crafted key
  // land in the wrong tenant.
  const parts = key.split(DELIMITER);
  if (parts.some((part) => part === '')) return undefined;
  if (parts.length < 3) return undefined;

  const [root, rawTenant, ...segments] = parts;
  if (root !== rootOf(layout)) return undefined;

  let tenantId: TenantId;
  try {
    tenantId = canonicalTenantId(rawTenant!);
  } catch {
    return undefined;
  }
  // The tenant segment must ALREADY be canonical. Accepting `Acme` here
  // and folding it would make two distinct stored keys parse to one
  // tenant, so a key written under the wrong spelling would read as owned.
  if (rawTenant !== tenantId) return undefined;

  for (const segment of segments) {
    try {
      safeSegment(segment);
    } catch {
      return undefined;
    }
  }
  return { tenantId, segments };
}

/**
 * Does this key belong to this tenant?
 *
 * Implemented by parsing, not by `startsWith`. A prefix comparison is what
 * produces the `a` / `ab` collision, and it also accepts a key whose
 * tenant segment merely begins with the right characters.
 */
export function keyBelongsTo(key: string, tenantId: string, layout?: KeyLayout): boolean {
  const parsed = parseKey(key, layout);
  if (!parsed) return false;
  let expected: TenantId;
  try {
    expected = canonicalTenantId(tenantId);
  } catch {
    return false;
  }
  return parsed.tenantId === expected;
}
