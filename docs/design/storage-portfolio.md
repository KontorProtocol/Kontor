# Storage collateral and withdrawal recovery

A host reserves the frozen base of each distinct file once. The total includes
pending agreements, expired agreements the host has yet to leave, and files
held by an unresolved proof obligation. Only memberships serving active files
count toward the discount.

For reserved sum S and active count n, the floor is zero when S is zero.
Otherwise it is `S × (1 + 30 / ln(2 + max(1, n)))`. V1 evaluates the logarithm
as `log10(x) × 2.302585092994045684` and quantizes the multiplier before the
final multiplication. Use contract decimals for all amounts.

## Joining

Call `quote-join(node-id, agreement-id)` for an existing agreement or
`quote-create-and-join(node-id, descriptor)` before creating one. The second
view validates the descriptor without allocating a ledger slot. The next
create may take that slot and change the base. Both views report the height
they observed. A pending file expires at the start of `expires-at`.

The quote uses the current active count for admission. If `retained` is true,
the base is already included. `available-stake` is zero during a full withdrawal
request. `allowed` covers bond eligibility only. Check the liquid balance
separately for creation fees, gas and deposits.
`would-activate` describes the effect of a successful join, even when funding
falls short. `ongoing-floor` includes any discount the join would earn.
Execution checks the actual signer and recomputes all terms.

For example, a host serving a file with base 10 needs 311.378944786856339998
KOR to join a second file with base 1. Activation lowers the ongoing floor to
249.044681746678962353 KOR. If a penalty leaves 250 KOR, the host can leave
the larger file if replication allows and there is no hold. Leaving the smaller
file would raise the floor to 283.07176798805121818 KOR and is rejected.

## Creation and departure fees

Use `quote-create(descriptor)` to see the ledger slot, expiry height, weight,
base and creation burn. The development rate is 0.3% of the frozen base.
A 10 KOR base costs 0.03 KOR to create. The rate still needs production
calibration. Creating an agreement through NFT minting incurs this fee once.

Use `quote-leave(node-id, agreement-id)` for a current member. The quote
projects the replica counts before and after removal, any retained hold,
the resulting portfolio floor and current bond. A `blocked` reason of
`pending`, `replication` or `collateral` prevents departure. Blocked quotes
report zero burn. A missing agreement or membership returns an error.

A voluntary departure from an active agreement burns
`base × minimum² / eligible-before²`. With a minimum of three and four
replicas, leaving a 10 KOR file costs 5.625 KOR. Both fees round once to
the nearest atom, rounding ties up. Leaving an expired pending agreement,
forced removal and bond exhaustion incur no departure fee.

The operation signer pays from liquid KOR, including when another contract
forwards that signer. A sponsor covers gas and deposits. Quotes cannot
guarantee that the signer will have enough spendable KOR after the gas hold.
A failed operation rolls back its burn and all nested writes. Execution gas
still applies. A failed join in a separate operation of the same Bitcoin
transaction leaves a successful creation and its fee intact.

## Reading a quote

```ts
const { value, context } = await session.viewWithContext(
  new ContractAddress("filestorage", 0n, 0n),
  'quote-join(7, "file-a")',
);
```

The HTTP transport returns the WAVE result and the execution context of that
same read. Compare the full context when reusing a quote. A rollback can
change lineage or generation even at the same Bitcoin height. The method
rejects incomplete positions, including an unavailable checkpoint. The
ordinary `view` method still returns the WAVE result alone. Neither call
guarantees inclusion or reserves a price.

## Leaving and cancelling

An active exit must leave the minimum number of replicas and enough bonded
stake for the remaining portfolio. A challenge can retain the departing
file's base even though that file stops earning the host a discount.
An expired pending membership can always be released. Forced ejections
can leave the host underfunded without ejecting it from every other file.

A full withdrawal waits at least 2,028 blocks and remains blocked by storage
obligations. If a top-up is needed, the signer can call `cancel-unstake()`
even after maturity. For a request at height 100 and a remaining stake of 20
KOR, the decoded receipt reports `matures-at = 2128` and `bonded = 20`.
Cancellation leaves the stake in escrow and preserves holds. Normal transaction
costs apply. Top up, leave, settle outstanding obligations and request withdrawal
again. A new request starts a new delay.

## Withdrawing surplus while serving files

Only an inactive validator account can start either kind of withdrawal.
Storage-only accounts are inactive. Each account can have one request.
A request at height 100 matures at height 2,128. Payment requires a
`withdraw-stake()` call at or after maturity. The whole bond stays
slashable until payment.

- `begin-unstake()` requests all remaining stake. The signer cannot add
  stake or join a file during the request. A penalty that exhausts the
  bond clears the request and returns it in the slash result's `cleared`
  field alongside the host's `node-id`.
- `begin-partial-unstake(amount)` accepts a positive amount up to the
  current surplus. The signer can top up, but cannot cancel or replace
  the request. Top-ups preserve both the amount and maturity. Even if
  a penalty exhausts the bond, this request stays open until claimed.
- Both requests prevent registration as a validator. During a partial
  request, join admission uses `max(0, stake - requested)`. A voluntary
  departure checks the actual stake and can raise the required floor.

The surplus is the current bond above the portfolio floor, clamped at
zero. Unresolved challenges retain the file's base once. A possible
future penalty adds no separate reserve. Liquid storage deposits are
accounted for separately.

### Status and receipts

Read `get-withdrawal-status(holder)` at the observed Bitcoin height.
The view reports the bond, required collateral, surplus and the pending
request from `get-stake`. The pending request contains `kind` (full or
partial with its amount) and `matures-at`. The status view also reports
the blocks remaining, any blocker and the current payout estimate.
Execution recomputes the payout at the height where the call runs.

| State | Meaning |
| --- | --- |
| `unbonded` | An existing account has zero stake and no request. An unknown account returns an error. |
| `bonded` | There is no request. A validation blocker means the host must leave validation first. |
| `unbonding` | The delay has time remaining. A full request can already show a blocker. |
| `blocked` | A mature full request still has obligations. Check for active service, pending or expired membership, or a retained challenge hold. |
| `ready` | The request can close now. An estimate of zero is a valid partial withdrawal outcome. |

The partial payout is the smaller of the fixed request and the current
surplus. For a request of 100 KOR and a floor of 200 KOR, a bond of
320 pays 100, 260 pays 60 and 200 pays zero. All three close the request.
A failed transfer or an early claim leaves the request open.

Read the confirmed operation result for the completed withdrawal. It
includes the request, requested and paid amounts, bond before settlement,
required collateral, outcome and an `available-stake` limit when paid is
less than requested. The outcome describes how much was paid, so a
partial request can have a full outcome. A reduced payout can also follow
a lost portfolio discount. Check the slash record before attributing it
to a penalty. A missing pending request alone cannot establish payment,
cancellation or exhaustion. On a rollback discard affected receipts and
refresh the account.
