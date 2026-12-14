# @kontor/sdk

Types and utilities useful for working with the Kontor indexer.

```bash
# setup
npm ci

# test
npm run test

# test using playwright
npm run test:browser

# regenerate component and API bindings (Rust + podman/docker required)
../tools/kontor build sdk

# build
npm run build
```

Generated output uses the [shared pinned build](../tools/BUILD.md).
`npm run build:rs` is an alias; the regular npm build consumes checked-in output.

## Contract calls and errors

Generated calls return the success value directly. A WIT `result<T, error>`
becomes `Promise<T>` for a view or `Inst<T>` for a write. Awaiting a write submits
it and waits for its outcome. A successful `result<_, error>` resolves to
`undefined`.

```ts
import { ContractError } from "@kontor/sdk";

try {
  const page = await token.balances();
  console.log(page.items);
} catch (error) {
  if (error instanceof ContractError) {
    console.error(error.functionName, error.contract?.toString(), error.data);
  } else {
    throw error;
  }
}
```

When the contract returns `err`, `ContractError.data` preserves its decoded error
variant and payload, and `contract` and `functionName` identify the call. Execution
failures, such as traps or exhausted gas, also throw `ContractError` and may have
no contract-returned `data`. Transport failures continue to throw transport
errors. Only the outer WIT result is unwrapped; ordinary variants named `ok` or
`err` keep their meaning as data.

`simulate()`, `inspect()`, and `(await call.submit()).wait()` retain per-operation
diagnostics. Their `value` is the success value, and `contractError` contains the
structured error when the contract returned `err`. Status and gas remain
available, including all outcomes in a batch. Ordinary `await session.bulk(...)`
returns the tuple of success values or throws on failure. Throwing in JavaScript
does not roll back other operations that already executed on chain.

This changes the generated SDK API. Regenerate bindings and replace
`Result.unwrap(await call)` with `await call`. Move `Result.isErr` / `unwrapErr`
handling around ordinary calls into `try` / `catch`. The contract WIT and on-chain
behavior are unchanged; low-level WIT decoding still preserves result values.

## Protocol discovery and simulation context

`await session.getProtocol()` reads `/api/protocol`: the canonical protocol,
installed protocol manifests, supported transaction formats and host ABIs, and
certified-history progress. Heights and ordinals in this endpoint are decimal
strings, so use `BigInt` rather than `Number` for arithmetic. Managed nodes also
report build provenance separately from protocol identity. A `ready` response
means the reported local history is closed and its protocol is installed. It
does not prove that the node is at the network tip or authorized to sign.

`observation.bitcoin_tip` and `observation.checkpoint` contain full hashes and
their actual decimal heights from that same database transaction. A sparse
checkpoint can be older than the Bitcoin tip. Missing history makes
`observation` null; missing rows make the corresponding member null. Checkpoints
can be replaced by rollback and replay.

For cross-node comparison, require `availability === "ready"`, the expected
`chain_id`, and matching `certified.closed_height`. At that position compare the
full certified decision, canonical protocol and lineage, Bitcoin tip, and
checkpoint height and hash. Group by position, never by a hash being checked,
or divergent nodes would disappear into different groups. Different positions
mean lag or incomparable samples, not proof of divergence. Recovering and
unsupported responses are diagnostics only. A missing checkpoint is not a zero
hash or a successful equality check.

Use `simulateWithContext()` when retaining an execution preview or gas estimate:

```ts
const preview = await call.simulateWithContext();
console.log(preview.result.status, preview.result.gas);
console.log(preview.context.protocol_id, preview.context.lineage);
const batch = await session.bulk(firstCall, secondCall).simulateWithContext();
console.log(batch.result[0].gas, batch.result[1].status);
```

The context comes from the same execution selection as the simulated operations,
including the fabricated next-block height and rollback generation. It is not
fetched separately through discovery. Gas and results predict execution only
against that state; an intervening upgrade, rollback or other transaction can
change them. Re-simulate before relying on an old estimate. These methods neither
broadcast nor change the call's gas cap. Bitcoin fee rates remain a separate
estimate. Context identifiers are local provenance, not certified state roots or
promises of future inclusion.

Existing `simulate()` responses retain their original shape. Custom transports
may implement the optional `protocol` and `simulateWithContext` methods. If they
do not, the new SDK methods throw a `TransportError` rather than invent context
from a later discovery request.

## Token balance pages

Regenerate contract bindings from the current token WIT. `balances` takes an optional
`{ after, limit }` object, resolving to `{ items, next }`. Omitting either field
passes `none` to the contract; the contract chooses its default limit.
The wire signature now takes one `cursor-request` record instead of separate
cursor and limit arguments. Update clients alongside the rebuilt contracts.

Use `for await` directly on the call to walk items without managing the cursor:

```ts
for await (const balance of token.balances()) {
  console.log(balance.acc.toRaw(), balance.amt.toString());
}
```

Paginated calls fetch only when awaited or iterated. Iteration passes each cursor
through unchanged, retains the page size and other arguments, and stops
when `next` is `null`. `break` stops further page requests. Errors propagate to the
consumer without retrying. Empty pages with a continuation cursor are followed;
an unchanged non-null continuation cursor throws instead of repeating the page.

To resume, use `token.balances({ after: savedCursor })`. `await` still returns one page,
and `then`, `catch`, and `finally` work as before. Awaiting or iterating the same
call object shares its first page request, including failures. Each iteration
starts from that first page; later pages are fetched independently. Create a new
call to start a fresh read. Promise chaining returns an ordinary promise, so
iterate the original call object.

Pagination is explicitly declared by importing
`kontor:built-in/pagination.{cursor-request}` and using it as the final parameter.
The shared WIT validator requires a view context and a response record containing
`items: list<T>` and `next: option<string>`, optionally wrapped in a WIT `result`.
Aliases and additional filter parameters are supported. Structurally similar
functions without that imported type remain ordinary methods.

Rust bindings expose a builder under the original function name:

```rust
let page = token::balances().fetch()?;
let resumed = token::balances().after(cursor).fetch_with_limit(50)?;
for balance in token::balances().iter().take(50) {
    let balance = balance?;
}
```

Within the implementing contract, use `Self::balances(ctx)` with the same builder.
The exported `Guest` method takes the `CursorRequest` record and implements one
bounded read. Iterators use the contract's default limit, stop after an error,
and do no prefetching. `take(n)` caps yielded items; it does not cap calls or fuel,
and the last call may fetch more entries than the consumer uses. Host test
bindings expose asynchronous `fetch()` and `fetch_with_limit()` methods and retain
the existing runtime-error and contract-error layers.

For page-based interfaces or saving continuation cursors, await individual pages:

```ts
let after: string | null = null;
do {
  const page = await token.balances({ after, limit: 100n });
  for (const balance of page.items) {
    console.log(balance.acc.toRaw(), balance.amt.toString());
  }
  after = page.next;
} while (after !== null);
```

Pages contain at most 100 entries. Zero requests return an empty page; invalid
cursors throw a `ContractError`, including with a zero limit. Pass `next` back unchanged:
ordering follows canonical holder storage keys, not balances or numeric signer
IDs. A cursor still works after its holder's row is removed. `next: null` means
there were no more visible entries when that page was read.

Native and decimal tokens exclude core and burner accounts; the integer test
token excludes the burner. Reward pools and stored zero balances remain visible.
Each page reads current state independently. A multi-page walk is not a snapshot
across concurrent transfers, insertions, removals, or chain rollbacks.

## Resuming execution events

`session.events()` returns transaction observations and rollback signals. Both
carry an opaque `resumeToken`. Persist that token atomically with the transaction's
derived effects, or with the retraction of effects above a reorg's `forkHeight`.
Resume using session options `events: { from: savedToken }` with the same node and
filter. Receipt `id` values can be reused after rollback and must not be used as
resume tokens.

Without a token, the default follows the current tip. Set
`events: { start: "origin" }` explicitly to ingest canonical history. The node's
durable rollback journal covers offline clients and finality replay even when
Bitcoin hashes remain unchanged. Recovery may emit several reorg events before
replacement transactions when many rollbacks occurred while a client was offline.

A token from another node, a restored database epoch, or unavailable history
requires explicit resynchronization. These failures surface as `ReceiptStreamError`
with a typed `reason`; no automatic jump to the tip occurs. Older servers without
the receipt-stream endpoint are rejected. `DeepReorgError` is retained as a
deprecated export and is no longer emitted by the poller.

Events remain observations, not finality promises. Confirmation changes do not
emit the transaction again. Refresh confirmation metadata with
`await session.transaction(txid)`, including after rollback signals.

## Funding leases and uncertain publication

A failed broadcast request does not mean nothing was sent. Bitcoin can accept a
commit but reject its reveal, or accept both while the HTTP response is lost.
`submit`, `submitReveal`, and marketplace operations now retain a funding lease
when publication is uncertain and throw `SubmissionError` with a recovery handle.
Preparation or signing failure before publication releases the lease immediately.

```ts
import { SubmissionError } from "@kontor/sdk";

try {
  await call.submit();
} catch (error) {
  if (!(error instanceof SubmissionError)) throw error;
  const pending = error.recovery;
  console.log(pending.transactions, pending.report);
  // Read-only: succeeds only when every exact signed transaction is observed.
  await pending.reconcile();
  // Or explicitly retry the same bytes, without composing or signing again:
  // await pending.retry();
}
```

Both recovery methods reject with `SubmissionError` while the outcome remains
partial or unknown. Concurrent retry/reconcile calls share the current operation;
calling reconcile during a retry joins that retry, it does not cancel its relay.
An accepted handle returns its saved result without relaying or settling again.
`session.transport.pendingSubmissions()` provides the same handles if an error was
wrapped or discarded. Entries remain there until accepted or explicitly abandoned.
The signed hex, txid and wtxid are immutable. Reports distinguish a conflicting
witness from an unobserved transaction. Neither is permission to reuse its inputs.

`pending.abandon()` is an explicit conservative exit when recovery cannot finish.
It retires all original inputs used anywhere in the signed package from this
funding source, returns untouched candidates, and admits only positively observed
owned change that no signed child spends. It refuses while retry/reconcile is
running. Abandon does not cancel Bitcoin transactions or revoke signatures. Keep
`pending.transactions` and `pending.value` for external wallet repair. Coins may
need a wallet rescan or manual recovery; absence from a mempool is not proof they
are safe to spend again. For `Attachment.offer`, the prepared result's `value`
contains the `Offer`, including the signed seller detach PSBT, even if the attach
broadcast response is lost. Retry never asks the seller to sign again.

After recovery, use `session.transaction(revealTxid)` to look up execution and
confirmation. A newly joined event iterator may miss an already emitted receipt.
Bitcoin acceptance does not mean Kontor execution success, confirmation or finality.

Custom funding adapters now implement `reserve(): Promise<FundingLease>` instead
of source-wide `take/settle/release`. Each lease owns copied candidates and its own
monotonically narrowing `retain(used)` plus idempotent `release()` and
`settle({ spent, change })`. After signing, the transport retains only inputs used
by the package, releasing unused query-backed candidates before publication.
During preparation the full offered snapshot is reserved. Release is only safe before
publication; adapters must not let a stale lease modify a later reservation.
`inMemoryFunding` remains single-flight even after narrowing and supports optimistic change chaining.
`queryFunding(fetch)` preserves backend ordering but filters reserved and retired
outpoints, including from overlapping queries. `fetch` must provide a complete,
authoritative wallet snapshot. A retired outpoint is pruned when omitted by that
snapshot; active reservations are not. It does not cache optimistic change.

Reservations, filters and recovery handles last only for the source/transport
instance in this process. Share one source for a wallet's concurrent sessions.
They do not coordinate independent applications or survive process termination.
Persist signed recovery material if the application needs that capability.

Custom transports must implement `pendingSubmissions()` and return the structured
`BroadcastReport` from raw `broadcast()`. The HTTP broadcast and read-only reconcile
routes accept the same ordered transaction hex array. Reconciliation uses fresh
Bitcoin observations, including confirmed transactions when Bitcoin Core has
`txindex=1`. Without an available index, an unlocatable confirmed transaction stays
unknown. No compatibility fallback to the old `{ txid }` relay response is provided.
Immediately after confirmation, txindex may briefly lag; reconcile again rather
than treating that temporary unknown result as nonpublication.

## Dependency maintenance

Builds and CI use the Node 24 release pinned in `tools/build.json`. This build
pin does not impose a new runtime requirement on applications using the SDK.

The development toolchain currently retains JCO 1.39.0 and its transitive
`minimatch` 10.2.6 advisory
[GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249).
The reviewed JCO 1.42.0 release still selects the affected dependency. This is
an unresolved build-tool advisory, not a patched dependency or an audit ignore.
Revisit it when JCO selects a fixed version, then regenerate the component and
validate its bindings. Do not apply npm's suggested JCO downgrade or a forced
override without checking generator compatibility. Production-only and full
development audits must be reported separately.

## Native storage contracts

Import `Filestorage`, `Staking`, `Nft` and `storagePaddedLength` from
`@kontor/sdk/storage`. The build generates the typed contract bindings from
the repository's native WIT. See the [V1 storage client guide](../docs/design/storage-admission.md)
for file limits, quote examples, proof vectors and withdrawal history.
