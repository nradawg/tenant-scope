/**
 * tenant-scope — multi-tenant isolation that fails closed.
 *
 * The bug this exists to prevent is one line long:
 *
 *   SELECT * FROM documents WHERE id = ?
 *
 * It is correct in a single-tenant application, correct in every unit
 * test, and a data breach in production. There is no error, no warning,
 * and no failing assertion — the query returns a row, the row renders, and
 * one customer is looking at another's file.
 *
 * The defence is not remembering to add `AND tenant_id = ?`. Remembering
 * works until the day someone is tired, and it is unreviewable at scale
 * because the absence of a clause looks like nothing. The defence is
 * making the unscoped version impossible to express:
 *
 *   A SCOPE IS ISSUED, NOT CONSTRUCTED. `new TenantScope('victim')` would
 *   be authority for the asking — syntax validation is not authorization.
 *   Scopes come from `scopeFor(principal, tenant)`, which checks that the
 *   authenticated caller actually holds that tenant.
 *
 *   THE DEFAULT IS NO ROWS, NOT ALL ROWS. A repository reached without a
 *   scope returns nothing and says why. Every guard is written so its
 *   failure mode is an empty result or a thrown error, never a wider one.
 *
 *   CROSS-TENANT ACCESS IS A NAMED, AUDITED OPERATION. Support tooling
 *   genuinely needs it, and given no legitimate way someone adds a back
 *   door instead. So there is a front door: it requires a principal
 *   permitted to use it, a reason, and a sink that cannot be omitted — and
 *   it records reads as reads and writes as writes.
 *
 *   REFERENCES ARE CHECKED, NOT ASSUMED. A record pointing at another
 *   record's id is a second tenant boundary, and it is the one nobody
 *   guards: the row is fetched correctly under the right tenant, then a
 *   linked id from the request body reaches into someone else's data.
 */

import { randomUUID } from 'node:crypto';

import { canonicalTenantId, sameTenant, type TenantId } from './identity.js';
import { keyBelongsTo, keyFor, prefixFor, type KeyLayout } from './keys.js';

export * from './identity.js';
export * from './keys.js';

/**
 * A write that COMMITTED but whose completion could not be audited.
 *
 * Storage and the audit log are separate systems with no shared
 * transaction, so this window cannot be closed from inside a library that
 * does not own either. Failing silently would leave a durable change with
 * no record; reporting a plain failure would invite a retry that
 * duplicates it. So the caller is told exactly what happened and given the
 * operation id to reconcile with.
 */
export class AuditDeliveryError extends Error {
  constructor(
    readonly operationId: string,
    readonly tenantId: string,
    override readonly cause: unknown,
  ) {
    super(
      `Write ${operationId} for tenant "${tenantId}" COMMITTED, but its completion audit ` +
        'could not be recorded. Do not retry blindly — reconcile using this operation id.',
    );
    this.name = 'AuditDeliveryError';
  }
}

export class TenantAccessError extends Error {
  constructor(
    message: string,
    readonly code: 'unscoped' | 'crossTenant' | 'unownedReference' | 'notAuthorized' | 'conflict',
  ) {
    super(message);
    this.name = 'TenantAccessError';
  }
}

/** Anything owned by exactly one tenant. */
export interface Owned {
  tenantId: string;
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

export type AuditKind =
  | 'crossTenantRead'
  /** A write was authorized and is about to be attempted. */
  | 'crossTenantWriteAttempt'
  /** The write is durable. */
  | 'crossTenantWrite'
  /** The write was authorized but did not persist. */
  | 'crossTenantWriteFailed'
  | 'escalationGranted'
  | 'deniedRead'
  | 'deniedWrite';

export interface AuditEvent {
  kind: AuditKind;
  /** Who performed it — the authenticated principal, not the tenant. */
  actorId: string;
  /** Whose data it touched. */
  subjectTenantId: string;
  resource: string;
  /** Free text the caller had to supply. Empty is rejected. */
  reason: string;
  at: Date;
}

export interface AuditSink {
  /**
   * Persist the event.
   *
   * Returns a promise so callers can AWAIT durability. A void-returning
   * sink cannot be awaited, so a database- or queue-backed implementation
   * would let an escalation proceed while its audit write silently fails
   * — which is precisely the trace that must exist.
   */
  record(event: AuditEvent): Promise<void>;
}

/** Collects events in memory. Real deployments write these somewhere durable. */
export class MemoryAuditSink implements AuditSink {
  private readonly events: AuditEvent[] = [];

  async record(event: AuditEvent): Promise<void> {
    this.events.push({ ...event, at: new Date(event.at.getTime()) });
  }

  /** Detached copies — a caller must not be able to rewrite the log. */
  all(): AuditEvent[] {
    return this.events.map((event) => ({ ...event, at: new Date(event.at.getTime()) }));
  }

  get size(): number {
    return this.events.length;
  }
}

// ---------------------------------------------------------------------------
// Principals
// ---------------------------------------------------------------------------

/**
 * The authenticated caller.
 *
 * Built from a verified session or token by the application, never from a
 * request body. Everything in this module derives from it.
 */
export interface Principal {
  actorId: string;
  /** Tenants this principal legitimately acts as. */
  tenants: readonly string[];
  /**
   * What this principal may do through the audited front door.
   *
   * Read and write are SEPARATE. "Support can look at a customer's data
   * to answer a ticket" and "support can modify a customer's data" are
   * different grants, and collapsing them means every read-only support
   * identity silently carries write authority over every tenant.
   */
  escalate?: {
    read?: boolean;
    write?: boolean;
  };
}

/** What an escalated scope was actually granted. */
export interface EscalationGrant {
  read: boolean;
  write: boolean;
}

export interface ScopeOptions {
  audit?: AuditSink;
  now?: () => Date;
  keyLayout?: KeyLayout;
}

/** Escalation metadata, present only on a scope granted over the door. */
interface Escalation {
  actorId: string;
  reason: string;
  grant: EscalationGrant;
}

/**
 * Issue a scope. Assigned by the static block below, and never exported.
 *
 * A `static issue()` on the class would be a public factory no matter how
 * it is annotated: `@internal` is a documentation convention, not an
 * access control, and `TenantScope.issue(canonicalTenantId('victim'), ...)`
 * would hand out authority for the asking.
 */
let issueScope: (
  tenantId: TenantId,
  actorId: string,
  options: ScopeOptions,
  escalation?: Escalation,
) => TenantScope;

/**
 * Runtime proof that a scope came from `issueScope`.
 *
 * `private constructor` is a TypeScript restriction and nothing more: the
 * emitted JavaScript has an ordinary public constructor, so a plain JS
 * caller can `new TenantScope('victim', 'attacker', {})` and hand the
 * result straight to a repository. The `instanceof` guard accepts it. Only
 * a value the module never exports can close that.
 */
const ISSUE = Symbol('tenant-scope.issue');

/**
 * A tenant's authority, as a value you must be *given* to read anything.
 *
 * Issued once per request from the authenticated principal and passed
 * down. That is the whole design: a function that needs data needs a
 * Scope, and a Scope cannot be conjured from a tenant id.
 *
 * Every field that carries authority is an ECMAScript private field, not
 * a `readonly` property. TypeScript's `readonly` is erased at build time:
 * the compiled property stays writable, so a JavaScript caller holding a
 * legitimate scope could assign `scope.tenantId = 'victim'` and read the
 * victim's rows with no escalation and no audit event. A `#field` behind a
 * getter cannot be reassigned at all.
 */
export class TenantScope {
  readonly #tenantId: TenantId;
  readonly #actorId: string;
  readonly #audit: AuditSink | undefined;
  readonly #now: () => Date;
  readonly #keyLayout: KeyLayout | undefined;
  readonly #escalation: Escalation | undefined;

  private constructor(
    token: symbol,
    tenantId: TenantId,
    actorId: string,
    options: ScopeOptions,
    escalation?: Escalation,
  ) {
    if (token !== ISSUE) {
      throw new TenantAccessError(
        'A TenantScope must be issued by scopeFor() or escalatedScopeFor(). ' +
          'Constructing one directly would be authority for the asking.',
        'notAuthorized',
      );
    }
    this.#tenantId = tenantId;
    this.#actorId = actorId;
    this.#audit = options.audit;
    this.#now = options.now ?? ((): Date => new Date());
    this.#keyLayout = options.keyLayout;
    this.#escalation = escalation
      ? { ...escalation, grant: Object.freeze({ ...escalation.grant }) }
      : undefined;
    Object.freeze(this);
  }

  static {
    // The only construction path, closed over by the module.
    issueScope = (tenantId, actorId, options, escalation): TenantScope =>
      new TenantScope(ISSUE, tenantId, actorId, options, escalation);
  }

  get tenantId(): TenantId {
    return this.#tenantId;
  }

  get actorId(): string {
    return this.#actorId;
  }

  /** True when this authority came through the audited front door. */
  get isEscalated(): boolean {
    return this.#escalation !== undefined;
  }

  /**
   * What an escalated scope may do. An ordinary scope may do both.
   *
   * A frozen COPY. Returning the live object lets a caller holding a
   * read-only escalation set `scope.grant.write = true` and then write —
   * while the audit event still records `write=false`, so the log actively
   * misleads whoever reads it afterwards.
   */
  get grant(): Readonly<EscalationGrant> {
    return Object.freeze({ ...(this.#escalation?.grant ?? { read: true, write: true }) });
  }

  /** @internal Refuse an operation the escalation did not grant. */
  assertMay(operation: 'read' | 'write', resource: string): void {
    // Read from private state, never from the public getter.
    const granted = this.#escalation?.grant ?? { read: true, write: true };
    if (granted[operation]) return;
    throw new TenantAccessError(
      `Escalated access to "${this.#tenantId}" does not include ${operation} (${resource})`,
      'notAuthorized',
    );
  }

  /** Does this record belong to the scope's tenant? */
  owns(record: Owned): boolean {
    return sameTenant(record.tenantId, this.#tenantId);
  }

  /**
   * Assert ownership, throwing if not.
   *
   * Used where a record fetched by id is about to be returned. Even a
   * correctly scoped query is worth re-checking: the check is free, and it
   * catches the case where the scoping was lost between query and here.
   */
  async assertOwns(record: Owned, resource: string): Promise<void> {
    if (this.owns(record)) return;
    await this.#emit('deniedRead', record.tenantId, resource, 'record belongs to another tenant');
    throw new TenantAccessError(
      `Tenant "${this.#tenantId}" cannot access ${resource} owned by "${record.tenantId}"`,
      'crossTenant',
    );
  }

  /**
   * Keep only the records this tenant owns.
   *
   * The direction matters: it selects what IS owned rather than removing
   * what is not. A predicate written the other way lets a record with a
   * missing or malformed `tenantId` through, because it is not equal to
   * anyone else's either.
   */
  filter<T extends Owned>(records: readonly T[]): T[] {
    return records.filter((record) => this.owns(record));
  }

  /**
   * Stamp a record with this tenant on the way in.
   *
   * Overwrites any `tenantId` already on the object. A create endpoint
   * that trusts the body's tenant id lets a caller write into another
   * tenant, and this is the last place to take that decision away.
   */
  stamp<T extends object>(record: T): T & { tenantId: TenantId } {
    return { ...record, tenantId: this.#tenantId };
  }

  /**
   * Verify a referenced record belongs to this tenant before using its id.
   *
   * The boundary nobody guards. A pursuit is fetched correctly under the
   * right tenant, and then `body.customerId` — which came from the request
   * — is written into it verbatim.
   */
  async assertReference(reference: Owned | undefined, resource: string): Promise<void> {
    if (reference === undefined) {
      await this.#emit('deniedWrite', 'unknown', resource, 'referenced record does not exist');
      throw new TenantAccessError(
        `Referenced ${resource} does not exist, so its ownership cannot be verified`,
        'unownedReference',
      );
    }
    if (!this.owns(reference)) {
      await this.#emit(
        'deniedWrite',
        reference.tenantId,
        resource,
        'reference belongs to another tenant',
      );
      throw new TenantAccessError(
        `Referenced ${resource} belongs to tenant "${reference.tenantId}", not "${this.#tenantId}"`,
        'unownedReference',
      );
    }
  }

  /** A storage key inside this tenant's namespace. */
  key(...segments: string[]): string {
    return keyFor(this.#tenantId, segments, this.#keyLayout);
  }

  /** A delimiter-terminated prefix for listing this tenant's objects. */
  prefix(...segments: string[]): string {
    return prefixFor(this.#tenantId, segments, this.#keyLayout);
  }

  ownsKey(key: string): boolean {
    return keyBelongsTo(key, this.#tenantId, this.#keyLayout);
  }

  async assertOwnsKey(key: string): Promise<void> {
    if (this.ownsKey(key)) return;
    await this.#emit('deniedRead', 'unknown', key, 'key is outside the tenant prefix');
    throw new TenantAccessError(
      `Key "${key}" is not inside tenant "${this.#tenantId}"`,
      'crossTenant',
    );
  }

  /**
   * Record an operation performed under this scope.
   *
   * Only escalated scopes produce read/write events — an ordinary tenant
   * reading its own data is not an audit event, and logging it would bury
   * the ones that matter. @internal
   */
  async noteAccess(
    kind:
      | 'crossTenantRead'
      | 'crossTenantWriteAttempt'
      | 'crossTenantWrite'
      | 'crossTenantWriteFailed',
    resource: string,
  ): Promise<void> {
    if (!this.#escalation) return;
    // Awaited BEFORE the operation proceeds, so an unloggable escalated
    // access does not happen at all.
    await this.#emit(kind, this.#tenantId, resource, this.#escalation.reason);
  }

  async #emit(
    kind: AuditKind,
    subjectTenantId: string,
    resource: string,
    reason: string,
  ): Promise<void> {
    await this.#audit?.record({
      kind,
      actorId: this.#actorId,
      subjectTenantId,
      resource,
      reason,
      at: this.#now(),
    });
  }
}

// ---------------------------------------------------------------------------
// Issuing scopes
// ---------------------------------------------------------------------------

/**
 * A scope for a tenant the principal actually holds.
 *
 * The check is the point. Without it, a tenant id from a path parameter
 * becomes authority over that tenant.
 */
export async function scopeFor(
  principal: Principal,
  tenantId: string,
  options: ScopeOptions = {},
): Promise<TenantScope> {
  const requested = canonicalTenantId(tenantId);
  const held = principal.tenants.some((candidate) => sameTenant(candidate, requested));
  if (!held) {
    await options.audit?.record({
      kind: 'deniedRead',
      actorId: principal.actorId,
      subjectTenantId: requested,
      resource: '*',
      reason: 'principal does not hold this tenant',
      at: (options.now ?? ((): Date => new Date()))(),
    });
    throw new TenantAccessError(
      `Principal "${principal.actorId}" does not hold tenant "${requested}"`,
      'notAuthorized',
    );
  }
  return issueScope(requested, principal.actorId, options);
}

export interface EscalationOptions extends ScopeOptions {
  /** Why. Rejected if blank — an unexplained escalation is not auditable. */
  reason: string;
  /** REQUIRED here. An unlogged escalation is indistinguishable from a breach. */
  audit: AuditSink;
  /**
   * What to grant. Defaults to read only: an escalation that silently
   * carries write authority is how a support tool meant for looking
   * becomes a tool for changing.
   */
  grant?: Partial<EscalationGrant>;
}

/**
 * Deliberate, recorded access to another tenant's data.
 *
 * Requires a principal permitted to escalate, a reason, and a sink. The
 * grant is written to the sink BEFORE the scope is returned — a caller
 * that throws mid-operation must still have left a trace.
 */
export async function escalatedScopeFor(
  principal: Principal,
  subjectTenantId: string,
  options: EscalationOptions,
): Promise<TenantScope> {
  const requested: EscalationGrant = {
    read: options.grant?.read ?? true,
    write: options.grant?.write ?? false,
  };
  const allowed = principal.escalate ?? {};
  if (requested.read && !allowed.read) {
    throw new TenantAccessError(
      `Principal "${principal.actorId}" is not permitted to escalate for read`,
      'notAuthorized',
    );
  }
  if (requested.write && !allowed.write) {
    throw new TenantAccessError(
      `Principal "${principal.actorId}" is not permitted to escalate for write`,
      'notAuthorized',
    );
  }
  if (!requested.read && !requested.write) {
    throw new TenantAccessError('An escalation must grant at least one operation', 'notAuthorized');
  }
  const reason = options.reason?.trim() ?? '';
  if (reason === '') {
    throw new TenantAccessError(
      'Cross-tenant access requires a non-empty reason — an unexplained escalation is not auditable',
      'notAuthorized',
    );
  }
  if (!options.audit) {
    throw new TenantAccessError(
      'Cross-tenant access requires an audit sink — an unlogged escalation is ' +
        'indistinguishable from a breach',
      'notAuthorized',
    );
  }
  const subject = canonicalTenantId(subjectTenantId);

  // Snapshotted BEFORE the first await. `options` and `principal` stay
  // reachable by the caller, and by the audit callback itself: clearing
  // `options.audit` while the grant write is in flight would give the
  // scope no sink at all, and `noteAccess` would then silently skip every
  // operation event. Re-reading `actorId` afterwards could likewise
  // attribute the grant and the accesses it authorized to two different
  // people.
  const snapshot: ScopeOptions = {
    audit: options.audit,
    now: options.now ?? ((): Date => new Date()),
    ...(options.keyLayout === undefined ? {} : { keyLayout: { ...options.keyLayout } }),
  };
  const actorId = principal.actorId;
  const at = snapshot.now!();

  // AWAITED. The scope is not handed over until the grant is durable, so
  // an escalation whose audit write fails does not happen at all.
  await snapshot.audit!.record({
    kind: 'escalationGranted',
    actorId,
    subjectTenantId: subject,
    resource: `read=${requested.read} write=${requested.write}`,
    reason,
    at,
  });

  return issueScope(subject, actorId, snapshot, {
    actorId,
    reason,
    grant: requested,
  });
}

// ---------------------------------------------------------------------------
// Fail-closed repository
// ---------------------------------------------------------------------------

export type WriteOutcome = 'created' | 'updated' | 'conflict';

/** The narrow interface a scoped repository needs from its storage. */
export interface RecordSource<T extends Owned> {
  /**
   * Records for ONE tenant.
   *
   * The tenant is a parameter, not a filter applied afterwards. Loading
   * every tenant's rows and discarding most of them means the data left
   * the storage isolation boundary before anything checked it, and one
   * tenant's list request scales with the size of the whole system.
   */
  all(tenantId: string): Promise<readonly T[]>;
  /** Constrained too: a foreign row must not be fetched and then rejected. */
  byId(id: string, tenantId: string): Promise<T | undefined>;
  /**
   * Write, constrained to a tenant, ATOMICALLY.
   *
   * Returns `conflict` when a record with this id exists under a
   * DIFFERENT tenant. This is not advisory: a read-then-write in the
   * repository has a race, and without the constraint an id collision
   * silently transfers ownership of another tenant's row. In SQL this is
   * `UPDATE ... WHERE id = ? AND tenant_id = ?` plus a check that a row
   * was actually matched.
   */
  put(record: T, tenantId: string): Promise<WriteOutcome>;
}

/**
 * A repository that cannot be read without a scope.
 *
 * Every method takes the scope explicitly rather than reading it from
 * ambient state. Ambient context is convenient, and it is how a background
 * job ends up running with whatever scope the last request left behind.
 */
export class ScopedRepository<T extends Owned> {
  /**
   * ECMAScript private, not `private readonly`.
   *
   * A TypeScript-private constructor parameter is emitted as an ordinary
   * public field, so `repo.source.all('victim')` would reach the adapter
   * directly — past scope validation, tenant stamping, escalation
   * permissions, and every audit event.
   */
  readonly #source: RecordSource<T>;
  readonly #resource: string;

  constructor(source: RecordSource<T>, resource = 'record') {
    this.#source = source;
    this.#resource = resource;
  }

  /** All records this tenant owns. Never all records. */
  async list(scope: TenantScope): Promise<T[]> {
    assertScope(scope);
    scope.assertMay('read', `${this.#resource}:list`);
    await scope.noteAccess('crossTenantRead', `${this.#resource}:list`);
    // Constrained at the source, then filtered again as defence in depth.
    return scope.filter(await this.#source.all(scope.tenantId)).map(detach);
  }

  /**
   * One record by id, or undefined.
   *
   * A record owned by another tenant reads as ABSENT rather than
   * forbidden. Distinguishing the two tells an attacker which ids exist,
   * and an enumeration becomes a customer list.
   */
  async find(scope: TenantScope, id: string): Promise<T | undefined> {
    assertScope(scope);
    scope.assertMay('read', `${this.#resource}:${id}`);
    await scope.noteAccess('crossTenantRead', `${this.#resource}:${id}`);
    const record = await this.#source.byId(id, scope.tenantId);
    if (!record || !scope.owns(record)) return undefined;
    return detach(record);
  }

  async get(scope: TenantScope, id: string): Promise<T> {
    const record = await this.find(scope, id);
    if (!record) {
      throw new TenantAccessError(
        `No ${this.#resource} "${id}" for tenant "${scope.tenantId}"`,
        'crossTenant',
      );
    }
    return record;
  }

  /**
   * Write a record, stamped with the scope's tenant.
   *
   * The stamp is applied here rather than trusted from the caller, and the
   * write is tenant-constrained in the store, so saving under an id that
   * belongs to another tenant is a conflict rather than a takeover.
   */
  async save(scope: TenantScope, record: T): Promise<T> {
    assertScope(scope);
    // A read-only escalation must not be able to write.
    scope.assertMay('write', `${this.#resource}:save`);
    // Cloned on the way IN as well: an adapter that retains the object it
    // was handed would otherwise stay aliased to the caller's, who can
    // edit it after save returns.
    const stamped = structuredClone(scope.stamp(record)) as T;
    // ATTEMPT before, OUTCOME after. Emitting the write event up front and
    // never correcting it leaves the log asserting a change that a
    // conflict, a throw, or a timeout prevented — and a retry adds another
    // phantom write, so an incident reconstruction reads several writes
    // where none happened.
    // A stable id correlates the attempt with its outcome, and is the
    // handle for reconciling a commit whose audit did not land.
    const operationId = randomUUID();
    const label = `${this.#resource}:save#${operationId}`;
    await scope.noteAccess('crossTenantWriteAttempt', label);
    let outcome: WriteOutcome;
    try {
      outcome = await this.#source.put(stamped, scope.tenantId);
    } catch (error) {
      await scope.noteAccess('crossTenantWriteFailed', label).catch(() => undefined);
      throw error;
    }
    // Exhaustive. Treating anything-but-conflict as success means a
    // faulty adapter returning undefined, or a status added by version
    // skew, reads as persisted — silent data loss, with an escalated
    // write event already in the audit log saying it happened.
    switch (outcome) {
      case 'created':
      case 'updated':
        try {
          await scope.noteAccess('crossTenantWrite', label);
        } catch (error) {
          // The data already changed. See AuditDeliveryError.
          throw new AuditDeliveryError(operationId, scope.tenantId, error);
        }
        return detach(stamped);
      case 'conflict':
        await scope.noteAccess('crossTenantWriteFailed', label).catch(() => undefined);
        throw new TenantAccessError(
          `Cannot write ${this.#resource} — that id belongs to another tenant`,
          'conflict',
        );
      default:
        await scope.noteAccess('crossTenantWriteFailed', label).catch(() => undefined);
        throw new TenantAccessError(
          `Storage returned an unrecognized write outcome ${JSON.stringify(outcome)} — ` +
            'refusing to report the write as persisted',
          'conflict',
        );
    }
  }
}

/**
 * Reject anything that is not a real, issued scope.
 *
 * Catches `undefined` arriving from an optional parameter or a
 * partly-built request context. Without it, `filter` throws somewhere
 * deeper about a property of undefined, and the reviewer reading that
 * stack trace does not see a tenant isolation failure.
 */
/**
 * A frozen, detached copy of a record leaving the repository.
 *
 * Adapters commonly hand back the live backing object. Without this, a
 * READ-ONLY escalated caller can mutate the row it was shown — including
 * its `tenantId` — and the change lands in storage without ever passing
 * the write-permission check or producing a write audit event.
 */
function detach<T extends Owned>(record: T): T {
  // DEEP. A shallow copy leaves nested objects and arrays aliased to the
  // adapter's record, so a read-only caller can mutate a nested value and
  // change stored data without passing assertMay, save, or any write
  // audit event.
  return deepFreeze(structuredClone(record));
}

function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') return value;
  Object.freeze(value);
  for (const nested of Object.values(value as Record<string, unknown>)) deepFreeze(nested);
  return value;
}

function assertScope(scope: TenantScope | undefined | null): asserts scope is TenantScope {
  if (!(scope instanceof TenantScope)) {
    throw new TenantAccessError(
      'A TenantScope is required. Reads and writes are unscoped by default and return nothing.',
      'unscoped',
    );
  }
}
