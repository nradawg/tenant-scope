import { beforeAll, describe, expect, it } from 'vitest';
import {
  KeyError,
  MAX_TENANT_ID_LENGTH,
  MemoryAuditSink,
  AuditDeliveryError,
  ScopedRepository,
  TenantAccessError,
  TenantIdError,
  TenantScope,
  canonicalTenantId,
  escalatedScopeFor,
  scopeFor,
  keyBelongsTo,
  keyFor,
  parseKey,
  prefixFor,
  safeSegment,
  sameTenant,
  tryCanonicalTenantId,
  type Owned,
  type AuditEvent,
  type Principal,
  type RecordSource,
  type WriteOutcome,
} from '../src/index.js';

const NOW = new Date('2026-08-02T12:00:00Z');
const now = () => NOW;

interface Doc extends Owned {
  id: string;
  title: string;
}

/** A store whose write is tenant-constrained, as the contract requires. */
function source(records: Doc[]): RecordSource<Doc> & { records: Doc[] } {
  return {
    records,
    async all(tenantId: string) {
      // Constrained at the source: foreign rows never leave storage.
      return records.filter((r) => sameTenant(r.tenantId, tenantId));
    },
    async byId(id: string, tenantId: string) {
      const found = records.find((r) => r.id === id);
      return found && sameTenant(found.tenantId, tenantId) ? found : undefined;
    },
    async put(record: Doc, tenantId: string): Promise<WriteOutcome> {
      const index = records.findIndex((r) => r.id === record.id);
      if (index < 0) {
        records.push(record);
        return 'created';
      }
      // The constraint: an id owned by another tenant is a conflict, not
      // an ownership transfer.
      if (!sameTenant(records[index]!.tenantId, tenantId)) return 'conflict';
      records[index] = record;
      return 'updated';
    },
  };
}

const acmeUser: Principal = { actorId: 'user-1', tenants: ['acme'] };
const globexUser: Principal = { actorId: 'user-2', tenants: ['globex'] };
const support: Principal = {
  actorId: 'support-1',
  tenants: ['acme'],
  escalate: { read: true },
};
const supportWriter: Principal = {
  actorId: 'support-2',
  tenants: ['acme'],
  escalate: { read: true, write: true },
};

// ---------------------------------------------------------------------------
// Identity
// ---------------------------------------------------------------------------

describe('tenant identity', () => {
  it('accepts a plain id and folds case', async () => {
    expect(canonicalTenantId('acme')).toBe('acme');
    expect(canonicalTenantId('Acme')).toBe('acme');
    expect(canonicalTenantId('  ACME  ')).toBe('acme');
    expect(canonicalTenantId('acme-corp_2')).toBe('acme-corp_2');
  });

  it('normalizes before validating, rather than rewriting into another id', async () => {
    // NFD café: e + combining acute. It is a different JS string from NFC
    // café, and object stores compare bytes — so accepting one spelling
    // and folding the other is how two tenants share a key.
    const decomposed = 'café';
    expect(decomposed.normalize('NFC')).toBe('café');
    // Both are rejected: non-ASCII never reaches a key at all.
    expect(() => canonicalTenantId(decomposed)).toThrow(TenantIdError);
    expect(() => canonicalTenantId('café')).toThrow(TenantIdError);
  });

  it('rejects separators and traversal', async () => {
    for (const bad of ['a/b', '../etc', '..', '.', 'a\\b', 'a b', 'a.b']) {
      expect(() => canonicalTenantId(bad), bad).toThrow(TenantIdError);
    }
  });

  it('rejects empty, oversized, and non-string ids', async () => {
    expect(() => canonicalTenantId('')).toThrow(/cannot be empty/);
    expect(() => canonicalTenantId('   ')).toThrow(/cannot be empty/);
    expect(() => canonicalTenantId('a'.repeat(MAX_TENANT_ID_LENGTH + 1))).toThrow(/exceeds/);
    expect(() => canonicalTenantId(null as unknown as string)).toThrow(/must be a string/);
  });

  it('requires the id to start with an alphanumeric', async () => {
    expect(() => canonicalTenantId('-acme')).toThrow(TenantIdError);
    expect(() => canonicalTenantId('_acme')).toThrow(TenantIdError);
  });

  it('compares tenants after canonicalizing both sides', async () => {
    expect(sameTenant('Acme', 'acme')).toBe(true);
    expect(sameTenant(' acme ', 'ACME')).toBe(true);
    expect(sameTenant('acme', 'globex')).toBe(false);
  });

  it('makes an invalid id equal to nothing, including itself', async () => {
    // Otherwise a malformed id acts as a wildcard that matches any other
    // equally malformed one.
    expect(sameTenant('a/b', 'a/b')).toBe(false);
    expect(sameTenant('', '')).toBe(false);
    expect(tryCanonicalTenantId('a/b')).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Keys — the prefix collision
// ---------------------------------------------------------------------------

describe('storage keys', () => {
  it('builds a namespaced key', async () => {
    expect(keyFor('acme', ['pursuits', 'p1', 'brief.pdf'])).toBe(
      'tenants/acme/pursuits/p1/brief.pdf',
    );
  });

  it('honours a custom root', async () => {
    expect(keyFor('acme', ['x'], { root: 'firms' })).toBe('firms/acme/x');
  });

  it('terminates a listing prefix with the delimiter', async () => {
    // Without it, listing tenant "a" also returns tenant "ab" — every
    // object store list is a raw string prefix scan.
    const a = prefixFor('a');
    const ab = prefixFor('ab');
    expect(a).toBe('tenants/a/');
    expect(ab.startsWith(a)).toBe(false);
  });

  it('does not let one tenant enumerate a longer-named sibling', async () => {
    const shortKey = keyFor('a', ['doc.pdf']);
    const longKey = keyFor('ab', ['doc.pdf']);
    expect(longKey.startsWith(prefixFor('a'))).toBe(false);
    expect(shortKey.startsWith(prefixFor('a'))).toBe(true);
  });

  it('rejects traversal in any segment', async () => {
    expect(() => keyFor('acme', ['..', 'etc'])).toThrow(/traverse/);
    expect(() => keyFor('acme', ['a/b'])).toThrow(KeyError);
    expect(() => keyFor('acme', ['.'])).toThrow(/traverse/);
    expect(() => safeSegment('../x')).toThrow(KeyError);
  });

  it('rejects an empty or oversized segment', async () => {
    expect(() => keyFor('acme', [''])).toThrow(/cannot be empty/);
    expect(() => keyFor('acme', ['a'.repeat(256)])).toThrow(/exceeds/);
    expect(() => keyFor('acme', [])).toThrow(/at least one segment/);
  });

  it('parses a key back to its tenant', async () => {
    expect(parseKey('tenants/acme/pursuits/p1')).toEqual({
      tenantId: 'acme',
      segments: ['pursuits', 'p1'],
    });
  });

  it('refuses to parse anything ambiguous rather than guessing', async () => {
    // "I cannot tell whose this is" must never resolve to "yours".
    expect(parseKey('tenants//x')).toBeUndefined();
    expect(parseKey('tenants/acme/')).toBeUndefined();
    expect(parseKey('tenants/acme')).toBeUndefined();
    expect(parseKey('other/acme/x')).toBeUndefined();
    expect(parseKey('')).toBeUndefined();
    expect(parseKey('tenants/a b/x')).toBeUndefined();
  });

  it('refuses a key whose tenant segment is not already canonical', async () => {
    // Folding here would make two distinct stored keys parse to one
    // tenant, so a key written under the wrong spelling would read as
    // owned.
    expect(parseKey('tenants/Acme/x')).toBeUndefined();
    expect(keyBelongsTo('tenants/Acme/x', 'acme')).toBe(false);
  });

  it('decides ownership by parsing, not by prefix comparison', async () => {
    expect(keyBelongsTo('tenants/a/doc.pdf', 'a')).toBe(true);
    expect(keyBelongsTo('tenants/ab/doc.pdf', 'a')).toBe(false);
    expect(keyBelongsTo('tenants/a/doc.pdf', 'ab')).toBe(false);
    expect(keyBelongsTo('tenants/a/doc.pdf', 'a/b')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------

describe('scope', () => {
  let acme: TenantScope;
  let globex: TenantScope;
  beforeAll(async () => {
    acme = await scopeFor(acmeUser, 'acme', { now });
    globex = await scopeFor(globexUser, 'globex', { now });
  });

  it('recognizes what it owns', async () => {
    expect(acme.owns({ tenantId: 'acme' })).toBe(true);
    expect(acme.owns({ tenantId: 'ACME' })).toBe(true);
    expect(acme.owns({ tenantId: 'globex' })).toBe(false);
  });

  it('does not own a record with a malformed tenant id', async () => {
    expect(acme.owns({ tenantId: '' })).toBe(false);
    expect(acme.owns({ tenantId: 'acme/x' })).toBe(false);
  });

  it('throws on a record it does not own, and audits the denial', async () => {
    const audit = new MemoryAuditSink();
    const scoped = await scopeFor(acmeUser, 'acme', { audit, now });
    await expect(scoped.assertOwns({ tenantId: 'globex' }, 'doc-7')).rejects.toThrow(TenantAccessError);
    expect(audit.all()).toHaveLength(1);
    expect(audit.all()[0]).toMatchObject({ kind: 'deniedRead', resource: 'doc-7' });
  });

  it('selects what it owns rather than removing what it does not', async () => {
    // A predicate written the other way lets a record with a missing or
    // malformed tenantId through — it is not equal to anyone else either.
    const records = [
      { tenantId: 'acme', id: '1', title: 'mine' },
      { tenantId: 'globex', id: '2', title: 'theirs' },
      { tenantId: '', id: '3', title: 'malformed' },
      { tenantId: 'acme/x', id: '4', title: 'malformed too' },
    ];
    expect(acme.filter(records).map((r) => r.id)).toEqual(['1']);
    expect(globex.filter(records).map((r) => r.id)).toEqual(['2']);
  });

  it('stamps a record, overwriting any tenant the caller supplied', async () => {
    // A create endpoint that trusts the request body lets a caller write
    // into someone else's account.
    expect(acme.stamp({ id: '1', tenantId: 'globex' })).toEqual({ id: '1', tenantId: 'acme' });
  });

  it('checks a referenced record before its id is used', async () => {
    // The boundary nobody guards: the parent is fetched correctly, then a
    // linked id from the request body reaches into another tenant.
    await expect(acme.assertReference({ tenantId: 'acme' }, 'customer')).resolves.toBeUndefined();
    await expect(acme.assertReference({ tenantId: 'globex' }, 'customer')).rejects.toThrow(
      /belongs to tenant "globex"/,
    );
  });

  it('treats a missing reference as unverifiable rather than fine', async () => {
    await expect(acme.assertReference(undefined, 'customer')).rejects.toThrow(/does not exist/);
  });

  it('builds keys and prefixes inside its own namespace', async () => {
    expect(acme.key('pursuits', 'p1')).toBe('tenants/acme/pursuits/p1');
    expect(acme.prefix('pursuits')).toBe('tenants/acme/pursuits/');
    expect(acme.ownsKey('tenants/acme/x')).toBe(true);
    expect(acme.ownsKey('tenants/globex/x')).toBe(false);
    await expect(acme.assertOwnsKey('tenants/globex/x')).rejects.toThrow(TenantAccessError);
  });

  it('rejects an invalid tenant id when issuing', async () => {
    await expect(scopeFor({ actorId: 'x', tenants: ['a/b'] }, 'a/b')).rejects.toThrow(TenantIdError);
  });

  it('cannot be constructed directly at runtime', async () => {
    // `private constructor` is a TypeScript restriction only: the emitted
    // JavaScript has an ordinary public constructor, and the instanceof
    // guard would accept whatever it produced.
    const Forge = TenantScope as unknown as new (...args: unknown[]) => TenantScope;
    expect(() => new Forge(Symbol('not-the-token'), 'victim', 'attacker', {})).toThrow(
      /must be issued/,
    );
    expect(() => new Forge('victim', 'attacker', {})).toThrow(/must be issued/);
  });

  it('exposes no public issuance path', () => {
    // `@internal` is a documentation convention, not an access control.
    const surface = TenantScope as unknown as Record<string, unknown>;
    expect(typeof surface['issue']).toBe('undefined');
    expect(Object.getOwnPropertyNames(TenantScope).filter((n) => typeof surface[n] === 'function'))
      .toEqual([]);
  });

  it('cannot be retargeted to another tenant at runtime', async () => {
    // `readonly` is erased at build time; the compiled property would stay
    // writable and a JS caller could point a legitimate scope at a victim.
    const scope = await scopeFor(acmeUser, 'acme', { now });
    const mutable = scope as unknown as Record<string, unknown>;
    expect(() => {
      mutable['tenantId'] = 'globex';
    }).toThrow();
    expect(scope.tenantId).toBe('acme');
    expect(Object.isFrozen(scope)).toBe(true);
  });

  it('does not let a read-only grant be mutated into write authority', async () => {
    const audit = new MemoryAuditSink();
    const scope = await escalatedScopeFor(support, 'globex', { reason: 'ticket', audit, now });
    // The getter hands back a frozen copy, so this changes nothing.
    expect(() => {
      (scope.grant as { write: boolean }).write = true;
    }).toThrow();
    expect(scope.grant.write).toBe(false);

    const repo = new ScopedRepository(source([{ tenantId: 'globex', id: '2', title: 't' }]));
    await expect(
      repo.save(scope, { tenantId: 'globex', id: '2', title: 'edited' }),
    ).rejects.toThrow(/does not include write/);
  });
});

// ---------------------------------------------------------------------------
// Fail-closed repository
// ---------------------------------------------------------------------------

describe('scoped repository', () => {
  const docs: Doc[] = [
    { tenantId: 'acme', id: '1', title: 'acme one' },
    { tenantId: 'acme', id: '2', title: 'acme two' },
    { tenantId: 'globex', id: '3', title: 'globex one' },
  ];
  let acme: TenantScope;
  let globex: TenantScope;
  beforeAll(async () => {
    acme = await scopeFor(acmeUser, 'acme', { now });
    globex = await scopeFor(globexUser, 'globex', { now });
  });

  it('constrains the read at the source rather than filtering afterwards', async () => {
    // Loading every tenant's rows and discarding most means the data left
    // the isolation boundary before anything checked it.
    const seen: string[] = [];
    const backing = source([...docs]);
    const spy = {
      ...backing,
      async all(tenantId: string) {
        seen.push(tenantId);
        return backing.all(tenantId);
      },
    };
    const repo = new ScopedRepository(spy);
    const rows = await repo.list(acme);
    expect(seen).toEqual(['acme']);
    expect(rows.every((r) => r.tenantId === 'acme')).toBe(true);
  });

  it('lists only what the scope owns', async () => {
    const repo = new ScopedRepository(source([...docs]));
    expect((await repo.list(acme)).map((d) => d.id)).toEqual(['1', '2']);
    expect((await repo.list(globex)).map((d) => d.id)).toEqual(['3']);
  });

  it('reports another tenant record as absent, not forbidden', async () => {
    // Distinguishing the two tells an attacker which ids exist, and an
    // enumeration becomes a customer list.
    const repo = new ScopedRepository(source([...docs]));
    expect(await repo.find(acme, '3')).toBeUndefined();
    expect(await repo.find(acme, 'nonexistent')).toBeUndefined();
    await expect(repo.get(acme, '3')).rejects.toThrow(/No record "3" for tenant "acme"/);
    await expect(repo.get(acme, 'nonexistent')).rejects.toThrow(/No record "nonexistent"/);
  });

  it('returns what the scope does own', async () => {
    const repo = new ScopedRepository(source([...docs]));
    expect((await repo.get(acme, '1')).title).toBe('acme one');
  });

  it('stamps on save rather than trusting the payload', async () => {
    const backing = source([...docs]);
    const repo = new ScopedRepository(backing);
    const saved = await repo.save(acme, { tenantId: 'globex', id: '9', title: 'smuggled' });

    expect(saved.tenantId).toBe('acme');
    expect(await repo.find(globex, '9')).toBeUndefined();
    expect((await repo.find(acme, '9'))?.title).toBe('smuggled');
  });

  it('does not let a read-only scope mutate a record it was shown', async () => {
    // Adapters commonly hand back the live backing object, so without
    // detaching, a read-only escalation can edit the row — including its
    // tenantId — with no write check and no write audit event.
    const audit = new MemoryAuditSink();
    const backing = source([{ tenantId: 'globex', id: '2', title: 'original' }]);
    const repo = new ScopedRepository(backing);
    const scope = await escalatedScopeFor(support, 'globex', { reason: 'ticket', audit, now });

    const [row] = await repo.list(scope);
    expect(Object.isFrozen(row)).toBe(true);
    expect(() => {
      (row as unknown as Doc).title = 'edited';
    }).toThrow();
    expect(backing.records[0]!.title).toBe('original');

    const found = await repo.find(scope, '2');
    expect(() => {
      (found as unknown as Doc).tenantId = 'acme';
    }).toThrow();
    expect(backing.records[0]!.tenantId).toBe('globex');
  });

  it('detaches nested values, not just the outer record', async () => {
    // A shallow copy leaves nested objects aliased to the adapter's row,
    // so a read-only caller can still change stored data.
    interface Nested extends Owned {
      id: string;
      meta: { tags: string[] };
    }
    const backing: Nested[] = [{ tenantId: 'globex', id: '1', meta: { tags: ['original'] } }];
    const adapter = {
      async all(tenantId: string) {
        return backing.filter((r) => sameTenant(r.tenantId, tenantId));
      },
      async byId(id: string, tenantId: string) {
        const found = backing.find((r) => r.id === id);
        return found && sameTenant(found.tenantId, tenantId) ? found : undefined;
      },
      async put(): Promise<WriteOutcome> {
        return 'updated';
      },
    };
    const audit = new MemoryAuditSink();
    const repo = new ScopedRepository<Nested>(adapter);
    const scope = await escalatedScopeFor(support, 'globex', { reason: 'ticket', audit, now });

    const [row] = await repo.list(scope);
    expect(() => row!.meta.tags.push('injected')).toThrow();
    expect(() => {
      row!.meta.tags[0] = 'rewritten';
    }).toThrow();
    expect(backing[0]!.meta.tags).toEqual(['original']);
  });

  it('reports a committed write whose audit failed as exactly that', async () => {
    // Storage and the audit log have no shared transaction. Reporting a
    // plain failure would invite a retry that duplicates the change.
    let phase = 0;
    const flaky = {
      async record() {
        phase++;
        // Grant, attempt, then fail on the completion event.
        if (phase === 3) throw new Error('audit store unreachable');
      },
    };
    const backing = source([]);
    const repo = new ScopedRepository(backing);
    const scope = await escalatedScopeFor(supportWriter, 'acme', {
      reason: 'ticket',
      audit: flaky,
      now,
      grant: { read: true, write: true },
    });

    const failure = (await repo
      .save(scope, { tenantId: 'acme', id: '7', title: 'x' })
      .catch((error: unknown) => error)) as AuditDeliveryError;

    expect(failure).toBeInstanceOf(AuditDeliveryError);
    expect(failure.operationId).toBeTruthy();
    expect(failure.message).toMatch(/COMMITTED/);
    // The row really is there — a blind retry would duplicate it.
    expect(backing.records).toHaveLength(1);
  });

  it('correlates the attempt and its outcome with one operation id', async () => {
    const audit = new MemoryAuditSink();
    const repo = new ScopedRepository(source([]));
    const scope = await escalatedScopeFor(supportWriter, 'acme', {
      reason: 'ticket',
      audit,
      now,
      grant: { read: true, write: true },
    });
    await repo.save(scope, { tenantId: 'acme', id: '8', title: 'x' });

    const writes = audit.all().filter((e) => e.kind.startsWith('crossTenantWrite'));
    expect(writes).toHaveLength(2);
    expect(new Set(writes.map((e) => e.resource)).size).toBe(1);
  });

  it('records a failed write as failed, not as a completed one', async () => {
    // Emitting the write event up front and never correcting it leaves
    // the log asserting a change that never happened, and each retry adds
    // another phantom write.
    const audit = new MemoryAuditSink();
    const backing = source([{ tenantId: 'globex', id: '3', title: 'theirs' }]);
    const repo = new ScopedRepository(backing);
    const scope = await escalatedScopeFor(supportWriter, 'acme', {
      reason: 'ticket',
      audit,
      now,
      grant: { read: true, write: true },
    });

    await expect(repo.save(scope, { tenantId: 'acme', id: '3', title: 'takeover' })).rejects.toThrow(
      /belongs to another tenant/,
    );
    const kinds = audit.all().map((e) => e.kind);
    expect(kinds).toEqual([
      'escalationGranted',
      'crossTenantWriteAttempt',
      'crossTenantWriteFailed',
    ]);
    expect(kinds).not.toContain('crossTenantWrite');
  });

  it('records a throwing write as failed too', async () => {
    const audit = new MemoryAuditSink();
    const backing = source([]);
    const broken = {
      ...backing,
      async put(): Promise<WriteOutcome> {
        throw new Error('storage unreachable');
      },
    };
    const repo = new ScopedRepository(broken);
    const scope = await escalatedScopeFor(supportWriter, 'acme', {
      reason: 'ticket',
      audit,
      now,
      grant: { read: true, write: true },
    });

    await expect(repo.save(scope, { tenantId: 'acme', id: '9', title: 'x' })).rejects.toThrow(
      'storage unreachable',
    );
    expect(audit.all().map((e) => e.kind)).toContain('crossTenantWriteFailed');
  });

  it('refuses to save over an id owned by another tenant', async () => {
    // Stamping alone is not enough: an unconstrained put replaces the
    // existing row and transfers its ownership.
    const backing = source([...docs]);
    const repo = new ScopedRepository(backing);
    await expect(
      repo.save(acme, { tenantId: 'acme', id: '3', title: 'takeover' }),
    ).rejects.toThrow(/belongs to another tenant/);

    // Globex's record is untouched.
    expect(backing.records.find((r) => r.id === '3')).toEqual({
      tenantId: 'globex',
      id: '3',
      title: 'globex one',
    });
  });

  it('updates its own record without conflict', async () => {
    const backing = source([...docs]);
    const repo = new ScopedRepository(backing);
    await repo.save(acme, { tenantId: 'acme', id: '1', title: 'renamed' });
    expect((await repo.get(acme, '1')).title).toBe('renamed');
  });

  it('does not expose the raw adapter', async () => {
    // A TypeScript-private constructor parameter is emitted as a public
    // field, so repo.source.all('victim') would reach past every guard.
    const repo = new ScopedRepository(source([...docs]));
    const surface = repo as unknown as Record<string, unknown>;
    expect(surface['source']).toBeUndefined();
    expect(surface['resource']).toBeUndefined();
    expect(Object.keys(repo)).toEqual([]);
  });

  it('refuses an unrecognized write outcome rather than reporting success', async () => {
    // A faulty adapter returning undefined would otherwise read as
    // persisted, with an audit event already claiming it happened.
    const backing = source([...docs]);
    const broken = {
      ...backing,
      async put() {
        return undefined as unknown as WriteOutcome;
      },
    };
    const repo = new ScopedRepository(broken);
    await expect(repo.save(acme, { tenantId: 'acme', id: '5', title: 'x' })).rejects.toThrow(
      /unrecognized write outcome/,
    );
  });

  it('refuses to read or write without a scope', async () => {
    // The default is no rows, not all rows.
    const repo = new ScopedRepository(source([...docs]));
    const missing = undefined as unknown as TenantScope;
    await expect(repo.list(missing)).rejects.toThrow(/TenantScope is required/);
    await expect(repo.find(missing, '1')).rejects.toThrow(TenantAccessError);
    await expect(repo.save(missing, docs[0]!)).rejects.toThrow(/unscoped/i);
  });

  it('refuses an object that merely looks like a scope', async () => {
    const repo = new ScopedRepository(source([...docs]));
    const fake = { tenantId: 'acme', owns: () => true, filter: (r: Doc[]) => r } as unknown as TenantScope;
    await expect(repo.list(fake)).rejects.toThrow(/TenantScope is required/);
  });
});

// ---------------------------------------------------------------------------
// The audited front door
// ---------------------------------------------------------------------------

describe('cross-tenant access', () => {
  it('grants a scope over another tenant and records it first', async () => {
    const audit = new MemoryAuditSink();
    const scope = await escalatedScopeFor(support, 'globex', {
      reason: 'support ticket 4471',
      audit,
      now,
    });

    expect(scope.tenantId).toBe('globex');
    expect(scope.isEscalated).toBe(true);
    expect(audit.all()[0]).toMatchObject({
      kind: 'escalationGranted',
      actorId: 'support-1',
      subjectTenantId: 'globex',
      reason: 'support ticket 4471',
    });
  });

  it('refuses a principal not permitted to escalate', async () => {
    const audit = new MemoryAuditSink();
    await expect(escalatedScopeFor(acmeUser, 'globex', { reason: 'curiosity', audit, now })).rejects.toThrow(/not permitted to escalate/);
    expect(audit.size).toBe(0);
  });

  it('records before handing over the scope, so a later throw still leaves a trace', async () => {
    const audit = new MemoryAuditSink();
    try {
      await escalatedScopeFor(support, 'globex', { reason: 'x', audit, now });
      throw new Error('caller exploded mid-operation');
    } catch {
      /* expected */
    }
    expect(audit.size).toBe(1);
  });

  it('refuses an unexplained escalation', async () => {
    const audit = new MemoryAuditSink();
    for (const reason of ['', '   ', undefined as unknown as string]) {
      await expect(
        escalatedScopeFor(support, 'globex', { reason, audit, now }),
      ).rejects.toThrow(/non-empty reason/);
    }
    expect(audit.size).toBe(0);
  });

  it('refuses an escalation with no audit sink', async () => {
    // An unlogged escalation is indistinguishable from a breach.
    await expect(escalatedScopeFor(support, 'globex', {
        reason: 'x',
        audit: undefined as unknown as MemoryAuditSink,
        now,
      })).rejects.toThrow(/requires an audit sink/);
  });

  it('still validates the subject tenant id', async () => {
    const audit = new MemoryAuditSink();
    await expect(
      escalatedScopeFor(support, 'a/b', { reason: 'x', audit, now }),
    ).rejects.toThrow(TenantIdError);
  });

  it('records escalated reads as reads and escalated writes as writes', async () => {
    // An admin modifying another tenant with only a read event logged
    // undermines both detection and recovery.
    const audit = new MemoryAuditSink();
    const docs: Doc[] = [{ tenantId: 'globex', id: '2', title: 'theirs' }];
    const repo = new ScopedRepository(source(docs), 'doc');
    const scope = await escalatedScopeFor(supportWriter, 'globex', {
      reason: 'ticket 1',
      audit,
      now,
      grant: { read: true, write: true },
    });

    await repo.list(scope);
    await repo.save(scope, { tenantId: 'globex', id: '2', title: 'edited' });

    const kinds = audit.all().map((e) => e.kind);
    expect(kinds).toEqual([
      'escalationGranted',
      'crossTenantRead',
      'crossTenantWriteAttempt',
      'crossTenantWrite',
    ]);
    expect(audit.all().every((e) => e.actorId === 'support-2')).toBe(true);
  });

  it('defaults an escalation to read-only', async () => {
    // "Support can look at a customer's data" and "support can change it"
    // are different grants; collapsing them arms every read-only tool.
    const audit = new MemoryAuditSink();
    const scope = await escalatedScopeFor(support, 'globex', { reason: 'ticket', audit, now });
    expect(scope.grant).toEqual({ read: true, write: false });

    const repo = new ScopedRepository(source([{ tenantId: 'globex', id: '2', title: 't' }]));
    await expect(
      repo.save(scope, { tenantId: 'globex', id: '2', title: 'edited' }),
    ).rejects.toThrow(/does not include write/);
  });

  it('refuses a write escalation to a read-only principal', async () => {
    const audit = new MemoryAuditSink();
    await expect(
      escalatedScopeFor(support, 'globex', {
        reason: 'ticket',
        audit,
        now,
        grant: { read: true, write: true },
      }),
    ).rejects.toThrow(/not permitted to escalate for write/);
    expect(audit.size).toBe(0);
  });

  it('ignores an audit sink swapped out mid-issuance', async () => {
    // The caller — or the audit callback itself — stays able to reach
    // `options`; clearing the sink while the grant write is in flight
    // would leave the scope with no sink and silently skip every
    // operation event.
    const real = new MemoryAuditSink();
    const options: {
      reason: string;
      audit: MemoryAuditSink;
      now: () => Date;
    } = { reason: 'ticket', audit: real, now };
    const saboteur = {
      async record(event: AuditEvent) {
        // Swap the sink out while the grant is still being persisted.
        options.audit = new MemoryAuditSink();
        await real.record(event);
      },
    };
    const scope = await escalatedScopeFor(supportWriter, 'globex', {
      ...options,
      audit: saboteur,
    });

    const repo = new ScopedRepository(source([{ tenantId: 'globex', id: '2', title: 't' }]));
    await repo.list(scope);
    // The access event still landed in the sink captured at issuance.
    expect(real.all().map((e) => e.kind)).toEqual(['escalationGranted', 'crossTenantRead']);
  });

  it('does not hand over authority when the audit write fails', async () => {
    // A void-returning sink cannot be awaited, so the escalation would
    // proceed while its trace silently failed to persist.
    const failing = {
      async record() {
        throw new Error('audit store unreachable');
      },
    };
    await expect(
      escalatedScopeFor(supportWriter, 'globex', { reason: 'ticket', audit: failing, now }),
    ).rejects.toThrow('audit store unreachable');
  });

  it('does not perform an escalated read whose access event cannot be logged', async () => {
    let allow = true;
    const flaky = {
      async record() {
        if (!allow) throw new Error('audit store unreachable');
      },
    };
    const scope = await escalatedScopeFor(supportWriter, 'globex', {
      reason: 'ticket',
      audit: flaky,
      now,
    });
    const backing = source([{ tenantId: 'globex', id: '2', title: 't' }]);
    let reads = 0;
    const counting = { ...backing, async all(t: string) { reads++; return backing.all(t); } };
    const repo = new ScopedRepository(counting);

    allow = false;
    await expect(repo.list(scope)).rejects.toThrow('audit store unreachable');
    expect(reads).toBe(0);
  });

  it('does not log an ordinary tenant reading its own data', async () => {
    // Logging every normal read buries the ones that matter.
    const audit = new MemoryAuditSink();
    const repo = new ScopedRepository(source([{ tenantId: 'acme', id: '1', title: 'mine' }]));
    await repo.list(await scopeFor(acmeUser, 'acme', { audit, now }));
    expect(audit.size).toBe(0);
  });

  it('lets the granted scope read the subject tenant and nobody else', async () => {
    const audit = new MemoryAuditSink();
    const docs: Doc[] = [
      { tenantId: 'acme', id: '1', title: 'acme' },
      { tenantId: 'globex', id: '2', title: 'globex' },
    ];
    const repo = new ScopedRepository(source(docs));
    const scope = await escalatedScopeFor(support, 'globex', { reason: 'ticket 1', audit, now });

    expect((await repo.list(scope)).map((d) => d.id)).toEqual(['2']);
    expect(await repo.find(scope, '1')).toBeUndefined();
  });

  it('copies audit events so a caller cannot rewrite the log', async () => {
    const audit = new MemoryAuditSink();
    await escalatedScopeFor(support, 'globex', { reason: 'x', audit, now });
    const events = audit.all();
    events[0]!.reason = 'tampered';
    events[0]!.at.setFullYear(1999);
    expect(audit.all()[0]!.reason).toBe('x');
    expect(audit.all()[0]!.at.getUTCFullYear()).toBe(2026);
  });
});

// ---------------------------------------------------------------------------
// Issuing scopes
// ---------------------------------------------------------------------------

describe('issuing scopes', () => {
  it('refuses a tenant the principal does not hold', async () => {
    // A tenant id from a path parameter must not become authority.
    const audit = new MemoryAuditSink();
    await expect(scopeFor(acmeUser, 'globex', { audit, now })).rejects.toThrow(/does not hold tenant/);
    expect(audit.all()[0]).toMatchObject({ kind: 'deniedRead', subjectTenantId: 'globex' });
  });

  it('accepts any tenant the principal does hold', async () => {
    const multi: Principal = { actorId: 'u', tenants: ['acme', 'globex'] };
    expect((await scopeFor(multi, 'globex', { now })).tenantId).toBe('globex');
  });

  it('compares held tenants canonically', async () => {
    const odd: Principal = { actorId: 'u', tenants: ['  ACME '] };
    expect((await scopeFor(odd, 'acme', { now })).tenantId).toBe('acme');
  });

  it('carries the actor id onto the scope', async () => {
    expect((await scopeFor(acmeUser, 'acme', { now })).actorId).toBe('user-1');
  });
});
