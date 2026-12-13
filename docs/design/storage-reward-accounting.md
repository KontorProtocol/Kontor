# Storage reward accounting

Implementation in #554, using the shared numeric foundation extracted into #556.
This enables scheduled storage
rewards, funded escrow and claims; it does not enable validatorless operation.
The [investigation](storage-rewards-investigation.md) records the policy decisions
and comparisons with other networks.

## Eligibility and payment

An activated file divides its frozen weight equally among active hosts.
First activation requires three hosts. A voluntary departure must leave at
least that many. Forced departures can leave fewer, even zero. The file
stays activated and still contributes to total storage weight.

A proof can arrive through the last transaction of deadline block D. The
block credits storage rewards before processing misses. A miss removes the
challenged enrollment from its file, so the survivors earn their new shares
starting in D+1. A signer who left and rejoined still owes the old penalty.
If bond remains, the new enrollment and service on other files continue,
even during a collateral shortfall.

If the bond reaches zero, the host loses all memberships, including pending
ones. Every affected file splits its weight among the survivors at the same
reward index. Unanswered obligations are closed and their holds released
before a new deposit can be made.

`claim-rewards()` pays the signer's accrued income across all its files to its
spendable token balance. It is available while serving, after leaving and after
bond exhaustion. Claims do not restore bonded stake, create new issuance, or
forfeit fractions. They pay ordinary transaction gas. `reward-balance(node-id)`
reports the currently claimable amount without changing state.

## Exact accounting

All token amounts below are integers in token atoms (10^-18 KOR). Let `Q = 10^36`
be accumulator precision, and `P = 10^18` the additional weight precision.

For a file with frozen Decimal weight `w` (expressed in its raw 18-place units)
and `N > 0` membership slots, each slot has integer earning weight:

```
p_f = floor(w * P / N)
```

The below-unit split remainder stays unallocated. A host's cached weight `h_i` is
the sum of its slot weights. The global eligible weight `E` sums `h_i` across
all hosts. Empty files contribute no earning weight. The dilution
denominator `D = Ω_raw * P` includes the existing genesis weight and every file
that has activated; consequently `0 <= E <= D`.

For the block's nominal storage budget `S`, advance a global index:

```
step = floor(S * Q / D)
A += step
```

The discarded index-division fraction stays unminted. A host with cached weight
`h`, snapshot `a`, whole-token-atom credit `c`, and fractional remainder `r` settles
at index `A` as follows:

```
(earned, r_new) = div_rem(h * (A - a) + r, Q)
c += earned
a = A
r = r_new
```

Each weight change first settles the old weight. Claims pay `c` and clear it,
retaining `r`. Fractions stay with the same signer across departures and re-entry.
There is no per-block recipient scan and no historical membership snapshot log.

For funding, the exact new liability is `step * E / Q`. Retain a global liability
remainder `R`, independent of when hosts settle or claim:

```
(whole, R_new) = div_rem(step * E + R, Q)
minted = whole + (R_new > 0 ? 1 : 0) - (R > 0 ? 1 : 0)
```

This is the change in `ceil(cumulative exact liability)`. Thus minted tokens cover
all valid whole-atom claims, while funding above exact liability stays below one
atom globally. Other escrow residue consists of owned unclaimed earnings and
their fractions. Since `E <= D`, `minted <= S`. Genesis dilution and stopped
slots do not create unassigned balances.

`mul-add-div-rem-integer` uses a bounded wide intermediate and accepts nonnegative
inputs with a positive divisor. Its quotient and remainder may use the full
256-bit magnitude range. Integer parsing and ordinary arithmetic now use that
same range; only conversion to a whole-value Decimal reserves the 18 fractional
digits. Decimal raw-unit conversions and compile-time Integer constants live in
the shared type implementation. See the [language audit](contract-language-reward-audit.md)
for the numeric changes and further storage opportunities. The account transition
uses explicit `share_weight`, `settled_index`, `claimable_units`, and
`fractional_remainder` fields; balance queries and mutations share the same
settlement calculation, and mutations persist the final account once.

## Membership changes and block work

Joins, voluntary leaves and forced removals settle the affected accounts
through the current index before changing their cached weights. Repeated
changes at the same index advance no time. Only the final split contributes
to the next block. No intermediate split earns income.

Expiry drains the active deadline index through D. Settlement reads the
next due penalty after each slash because exhaustion can resolve other
entries, including future challenges. It returns the number of penalties
applied. A challenge written off after exhaustion incurs no second slash.

When a bond runs out, the contract caches up to 128 changed accounts while
removing that host from all its files. The first change to an account settles
the credit at the current index. Later changes use the same index and apply
each file's independently rounded share with the usual checked arithmetic.
On a cache miss at capacity, accounts are written in signer ID order and the
contract continues in the same call. A reloaded account retains its fractional
credit. The contract saves the remaining accounts and the total weight before
returning. No other contract can read the intermediate reward state during
this loop. The next exhausted host starts with a fresh cache.

Claims and ordinary block accrual use a constant number of state operations.
A removal visits the remaining hosts on the file. Exhaustion visits the host's
outstanding challenges and memberships, including each affected roster.
The work in one block depends on their sizes and the number of simultaneous
misses. Production qualification still needs a worst-case block budget.

Membership generations, challenge bindings, weights and credits share the
ordinary versioned contract state and rollback history. This layout targets
a fresh genesis. It has no migration for existing state.

## Funding boundary and failure handling

`mint-emission` calculates both nominal shares from one supply snapshot and records
the storage budget. The core-only `allocate-storage-emission` consumes that budget
once at the same height, rejects negative or excessive allocations, mints the
allocated amount into STORAGE_POOL, and transfers it to filestorage's own escrow.
Claims use filestorage's existing unforgeable contract signer to transfer from that
escrow; no public pool-spending capability is introduced.

The reactor runs storage accrual beside ordering distribution before penalties,
inside the block savepoint. Exhaustion therefore preserves that block's earnings.
Claim credit updates and transfers share the ordinary contract-call savepoint;
a failed payout restores the credit. Replayed heights cannot mint or accrue twice.

Validation covers an independent eager integer oracle, membership/claim frequency,
empty periods, partial shortfalls, simultaneous misses and exhaustion, changes in
other agreements, large token amounts, authorization, failed payouts, rollback,
runtime reopening, and cross-runtime checkpoint equality. Gas calibration and
large-scale simulation remain separate work in #462 and #444.

Validation of the initial implementation on 2026-09-09: the full indexer release library suite with
`REGTEST=1` passed 479 tests (one existing ignored test) in 72.44 seconds after
compilation. Six shared numeric regressions and ten native filestorage unit tests
passed. Core indexer and native-contract Clippy checks passed with warnings denied;
contract binaries were rebuilt with the repository's pinned build image.

## Tracker consequences

After this replacement merges, close #441 as superseded. Its fee and deactivation
proposals remain tracked in #442; their absence here is not completion of that
scope. Check off #442's storage accumulator/emission/payout item, keeping the
economic umbrella open. This does not close #444, #445/#462, #453 or #463.

Refactor validation on 2026-09-10: 481 indexer release library tests passed with
`REGTEST=1` (two ignored, including the new opt-in cost benchmark), in 61.92 seconds
after compilation. The cost benchmark separately passed all six scenarios. Core
Clippy passed with warnings denied. The numeric foundation was validated and merged
separately in #556. See [cost measurements](storage-reward-costs.md).
