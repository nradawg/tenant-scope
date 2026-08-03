# tenant-scope

Multi-tenant isolation that **fails closed** — authority you must be issued, storage keys that cannot collide, and cross-tenant access as an audited exception rather than an accident.

```ts
import { escalatedScopeFor, ScopedRepository, scopeFor } from 'tenant-scope';

// From the authenticated session — never from a request body.
const principal = { actorId: 'user-1', tenants: ['acme'] };
const scope = await scopeFor(principal, 'acme');      // throws if they don't hold it

const docs = new ScopedRepository(adapter, 'document');
await docs.list(scope);        // only acme's rows, constrained at the source
await docs.find(scope, id);    // another tenant's row reads as ABSENT
await docs.save(scope, body);  // stamped with acme, conflict if the id isn't theirs

// Support tooling, through the front door
const support = { actorId: 'sup-1', tenants: ['acme'], escalate: { read: true } };
const view = await escalatedScopeFor(support, 'globex', {
  reason: 'ticket 4471',
  audit,                        // required — an unlogged escalation is a breach
});
```

## The bug this exists to prevent is one line long

```sql
SELECT * FROM documents WHERE id = ?
```

Correct in a single-tenant app, correct in every unit test, and a data breach in production. No error, no warning, no failing assertion — the query returns a row, the row renders, and one customer is looking at another's file.

The defence is not *remembering* to add `AND tenant_id = ?`. Remembering works until the day someone is tired, and it is unreviewable at scale because the absence of a clause looks like nothing. The defence is making the unscoped version impossible to express.

## Four rules

**A scope is issued, not constructed.** `new TenantScope('victim')` would be authority for the asking — syntax validation is not authorization. Scopes come from `scopeFor(principal, tenant)`, which checks the authenticated caller actually holds that tenant.

**The default is no rows, not all rows.** A repository reached without a scope returns nothing and says why. Every guard is written so its failure mode is an empty result or a thrown error, never a wider one.

**Cross-tenant access is a named, audited operation.** Support tooling genuinely needs it, and given no legitimate way, someone adds a back door instead. So there is a front door: it requires a principal permitted to use it, a written reason, and a sink that cannot be omitted. Read and write are **separate grants**, and it defaults to read-only.

**References are checked, not assumed.** A record pointing at another record's id is a second tenant boundary, and it is the one nobody guards: the row is fetched correctly under the right tenant, then a linked id from the request body reaches straight into someone else's data.

## The `a` / `ab` prefix collision

```
tenant "a"   → tenants/a/report.pdf
tenant "ab"  → tenants/ab/report.pdf

list(prefix: "tenants/a")  →  BOTH
```

Every object store's list is a raw string prefix scan, so tenant `a` enumerating its own objects gets `ab`'s as well. No amount of testing with ids like `acme` and `globex` surfaces it. `prefixFor` always ends at the delimiter, and `keyBelongsTo` decides by parsing rather than by `startsWith`.

Segments are **validated, never escaped** — a non-injective encoder lets two different segments collide, and proving injectivity for a hand-rolled one is harder than refusing the input.

## Unicode can alias its way into ASCII

```js
'K'.toLowerCase() === 'k'   // KELVIN SIGN
'K'.normalize('NFC')        // unchanged — NFC does not save you
```

Validate *after* folding and `K` is accepted as tenant `k`. If your identity provider treats those as different principals, one holds the other's tenant. So the shape is checked on the raw value, ASCII-only, **before** any normalization or case folding — which removes the whole class rather than playing whack-a-mole with `ſ`, `İ`, and the rest.

## What seven rounds of adversarial review changed

TypeScript's guarantees are compile-time. Nearly every finding was a place where that mattered:

- **`private constructor` is erased at build time.** The emitted JavaScript has an ordinary public constructor, and `instanceof` accepts whatever it produces. Closed with a module-private symbol the package never exports.
- **`private readonly source` is emitted as a public field**, so `repo.source.put(...)` reached the adapter past every guard. Now `#source`.
- **`readonly tenantId` stays writable**, so a JS caller holding a legitimate Acme scope could assign `scope.tenantId = 'victim'`. Now `#tenantId` behind a getter, on a frozen instance.
- **The `grant` getter returned the live object**, so a read-only escalation could set `grant.write = true` — while the audit event still recorded `write=false`, making the log actively misleading.
- **`AuditSink.record` returned `void`**, so durability could not be awaited and an escalation proceeded while its trace silently failed to persist.
- **Escalation read its options again after the first `await`**, so the sink could be swapped out mid-issuance. Snapshotted before.
- **Reads loaded every tenant's rows and filtered afterwards** — the data left the isolation boundary before anything checked it, and one tenant's list scaled with the whole system.
- **Records were returned by reference**, so a read-only caller could mutate the row it was shown. Deep-cloned and deep-frozen: a shallow copy leaves nested arrays aliased, which is the same bug one level down.
- **The write audit fired before the write**, so a conflict left the log asserting a change that never happened — and each retry added another phantom.

## Known limitations

Stated rather than papered over.

**Storage and the audit log have no shared transaction.** A write can commit and its completion audit then fail. This cannot be closed from inside a library that owns neither system, so `save` reports it as a distinct `AuditDeliveryError` carrying a stable `operationId` — the write **did** commit, a blind retry would duplicate it, and the id is the handle for reconciling. Closing it properly needs a transactional outbox or an adapter that commits both together.

**Records must be `structuredClone`-able.** Class instances, functions, and cyclic-with-identity values will not survive detachment intact. That is a deliberate trade: the alternative is handing back live adapter objects.

**Denial events are awaited, so a failing audit sink turns a denied access into an audit error.** The access is still refused, but the error the caller sees names the sink rather than the permission.

## Test

```bash
npm install
npm test   # 66 tests: forged scopes, prefix collisions, Unicode aliasing, audit outcomes
```

## License

MIT
