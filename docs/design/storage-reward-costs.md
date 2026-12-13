# Storage reward cost measurements

## Combining host updates on bond exhaustion

On 2026-12-13, the same release benchmark ran against the immediate settlement
contract at `60aa4fb2` and the aggregated version at `61a95d34`. Both used
the benchmark from `61a95d34` with fixed host keys. Each time is
the median of ten full block hooks on Linux ARM64. Builds shared the machine,
so small timing differences can reflect load. Get and Set count storage host
calls per hook.

| Hosts per file | Files | Misses | Bonds exhausted | Before (ms) | After (ms) | Get | Set |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 | 1 | 1 | 0 | 8.0 | 8.1 | 86 → 86 | 53 → 53 |
| 130 | 1 | 1 | 0 | 45.0 | 45.4 | 848 → 848 | 688 → 688 |
| 3 | 129 | 129 | 0 | 657.4 | 666.3 | 8,918 → 8,918 | 5,557 → 5,557 |
| 3 | 256 | 256 | 0 | 1,326.0 | 1,302.1 | 17,681 → 17,681 | 11,018 → 11,018 |
| 3 | 128 | 2 | 2 | 452.1 | 251.3 | 7,144 → 3,326 | 5,303 → 2,125 |
| 3 | 1,024 | 1 | 1 | 1,792.5 | 986.8 | 30,781 → 12,362 | 23,585 → 8,238 |
| 13 | 1,024 | 1 | 1 | 4,660.9 | 1,128.4 | 92,221 → 12,402 | 74,785 → 8,278 |

Only exhaustion uses the cache. The two largest portfolios reuse the
same hosts on every file, so their accounts fit in memory throughout.
The contract still visits each affected membership and recalculates each
file's split. With less overlap, it can save fewer writes.

The benchmark prints `REWARD_STATE` after the last timed hook for each
scenario. Each digest covers live paths, values, sizes, depositors and
deposited gas, ordered by path. The three contracts are filestorage,
staking and token. Write history and checkpoint order are outside this
comparison. The separate mixed-roster regression uses 132 hosts across
65 files and checks rewards and funding against an eager integer model
after the cache fills.

### Comparing settlement from the same state

Setup uses paid joins. Across the seven fixtures the aggregate gas used by
`join-agreement` increased by less than 0.06% in each. In the first case
it went from 4,436 to 4,437 gas. Fees burn tokens, so the supply used to
calculate the next emission already differs before settlement. Independent
runs therefore produced different token and filestorage digests. The
pre-hook supply differences matched the extra fees in every case.

A separate local comparison prepared each fixture with the original
contract, ran the hook, rolled back to the savepoint, then changed only
the filestorage Wasm in the test database and invalidated the component
cache before rerunning the hook. All 21 live-state digests matched across
the seven fixtures. This comparison isolates the effect of the hook.

## Immediate settlement at the proof deadline

Measured on 2026-12-13 on Linux ARM64 with a release build. The ignored
`penalty_lifecycle_costs` test times the V1 end-of-block hook with profiling
enabled. Each row repeats the same deadline ten times using a savepoint.
Fixture construction, user transactions, verification and rollback are
outside the timer. The hook includes emission, expiry, settlement, the next
challenge draw and validator processing. A concurrent build shared the machine.
The last three columns count storage host calls during a single hook.

| Hosts per file | Files | Misses | Bonds exhausted | Median (ms) | Range (ms) | Get | Set | Delete |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3 | 1 | 1 | 0 | 8.2 | 8.1 to 8.7 | 86 | 53 | 19 |
| 130 | 1 | 1 | 0 | 47.8 | 45.8 to 58.1 | 848 | 688 | 19 |
| 3 | 129 | 129 | 0 | 1,042.2 | 689.7 to 1,083.8 | 8,918 | 5,557 | 1,683 |
| 3 | 256 | 256 | 0 | 1,359.8 | 1,326.7 to 1,487.5 | 17,681 | 11,018 | 3,334 |
| 3 | 128 | 2 | 2 | 690.0 | 515.5 to 702.9 | 7,144 | 5,303 | 545 |
| 3 | 1,024 | 1 | 1 | 1,800.6 | 1,786.2 to 1,827.2 | 30,781 | 23,585 | 2,067 |
| 13 | 1,024 | 1 | 1 | 4,739.7 | 4,610.7 to 5,081.3 | 92,221 | 74,785 | 2,067 |

Every host joined every file. With bond remaining, one host missed all the
listed challenges on distinct files. For exhaustion, each affected host
started the deadline with one atom of bond and missed one challenge. This
forces removal across the entire portfolio. The two exhausted hosts exercise
overlapping removals on the same files.

Increasing the roster from three to thirteen for 1,024 files added 51,200
Set calls, five per extra survivor per file. All files share the same roster,
which maximizes opportunities to reuse accounts.

The fixtures concentrate work in one block. Production qualification still
needs a bound on work per block. These earlier measurements motivated the
account aggregation experiment above.

To reproduce the deadline cases, run this ignored test from `core`.

```sh
cargo test --locked --release -p indexer --lib penalty_lifecycle_costs -- --ignored --nocapture --test-threads=1
```

## Historical storage measurements

Measured on 2026-09-10 with the refactored #554 contracts and #556 numeric
foundation, using the existing composite numeric storage. The version of
`reward_costs_across_membership_and_file_counts` at the time checked payouts
and ran the staged cleanup to completion. The current test uses immediate
settlement.

These are single local release-mode runs, with compiled contracts cached and an
in-process database. Timing includes instrumentation and ordinary procedure fee
handling; it is not a production latency guarantee. Host fuel includes metered
host work and storage deposits across the operation. `Set` counts storage host
calls, not SQL queries. The gauge's final start/end pair is overwritten by fee
settlement calls, so this benchmark deliberately does not report it as total
operation fuel. Payload/deposit layout tests belong in the scalar-storage PR.

## Refined contract, before scalar storage

| Members | Files | Operation | Time (ms) | Host fuel | Set calls |
| ---: | ---: | --- | ---: | ---: | ---: |
| 3 | 1 | accrue | 8.78 | 26,175 | 32 |
| 3 | 1 | claim | 16.48 | 269,765 | 65 |
| 3 | 1 | leave | 29.32 | 1,179,810 | 126 |
| 3 | 1 | join | 31.91 | 1,293,940 | 133 |
| 9 | 1 | accrue | 8.80 | 26,225 | 32 |
| 9 | 1 | claim | 16.39 | 269,805 | 65 |
| 9 | 1 | leave | 57.55 | 2,883,140 | 276 |
| 9 | 1 | join | 59.67 | 2,999,180 | 283 |
| 32 | 1 | accrue | 8.80 | 26,245 | 32 |
| 32 | 1 | claim | 16.56 | 269,815 | 65 |
| 32 | 1 | leave | 172.18 | 9,345,795 | 851 |
| 32 | 1 | join | 179.79 | 9,536,545 | 858 |
| 128 | 1 | accrue | 8.61 | 26,295 | 32 |
| 128 | 1 | claim | 16.54 | 268,855 | 65 |
| 128 | 1 | leave | 642.51 | 36,386,215 | 3251 |
| 128 | 1 | join | 659.94 | 36,688,385 | 3258 |
| 3 | 16 | accrue | 8.59 | 26,215 | 32 |
| 3 | 16 | claim | 16.77 | 271,865 | 65 |
| 3 | 16 | leave | 30.04 | 1,248,010 | 131 |
| 3 | 16 | join | 31.22 | 1,303,930 | 133 |
| 3 | 64 | accrue | 8.63 | 26,255 | 32 |
| 3 | 64 | claim | 16.31 | 270,875 | 65 |
| 3 | 64 | leave | 29.34 | 1,241,930 | 131 |
| 3 | 64 | join | 31.04 | 1,300,840 | 133 |

Accrual and claims keep a constant number of state operations across these file
and membership counts. Ordinary joins/leaves scale with the affected file's
membership. No membership cap is introduced; their cost is paid by the initiating
transaction, whose gas limit still bounds executable work.

| Members | Files | Cleanup calls to finish | Slowest call (ms) | Total cleanup (ms) |
| ---: | ---: | ---: | ---: | ---: |
| 3 | 1 | 1 | 39.81 | 39.81 |
| 9 | 1 | 1 | 111.64 | 111.64 |
| 32 | 1 | 3 | 206.75 | 326.12 |
| 128 | 1 | 9 | 205.01 | 1192.62 |
| 3 | 16 | 1 | 352.45 | 352.45 |
| 3 | 64 | 3 | 685.73 | 1343.47 |

Cleanup is bounded by its step budget, but a step that removes a small file's
membership can update several accounts. The 64-file case shows the cost of
filling that budget with such steps. Claims during a pending job remained about
constant in these scenarios. The benchmark rolls those claims back so they do
not shorten the measured background fold work.

## Removing repeated account writes

The earlier structural refactor still persisted a settled account before
membership changes rewrote it, and claims cleared credit in a second write.
Computing the final state first reduced claim Set calls from 70 to 65 and a
128-member leave from 5,811 to 3,251. Claim host fuel fell about 17%; the latter
leave fell about 45%. Those operation counts substantiate the improvement without
relying on timing noise. In these runs, that leave fell from 934 ms to 643 ms.

## Scalar numeric storage comparison

The separate [scalar-storage change](scalar-numeric-storage.md) was measured with
the same six scenarios and harness, after the full workspace test run completed.
The scalar results below use the final shared numeric codec for values and indexes.
These remain single instrumented local runs; the counts are more robust evidence
than wall-clock comparisons. Host fuel includes deposits and the procedure's
ordinary fee-handling calls, and does not mean total operation fuel.

| Members | Files | Operation | Before (ms) | Scalar (ms) | Before Set/Get | Scalar Set/Get | Host fuel before → scalar |
| ---: | ---: | --- | ---: | ---: | --- | --- | --- |
| 3 | 1 | accrue | 8.78 | 6.91 | 32/33 | 8/9 | 26,175 → 16,635 |
| 3 | 1 | claim | 16.48 | 12.73 | 65/60 | 13/15 | 269,765 → 190,025 |
| 3 | 1 | leave | 29.32 | 20.29 | 126/131 | 34/41 | 1,179,810 → 896,980 |
| 3 | 1 | join | 31.91 | 19.89 | 133/138 | 37/45 | 1,293,940 → 986,790 |
| 128 | 1 | accrue | 8.61 | 3.98 | 32/33 | 8/9 | 26,295 → 16,655 |
| 128 | 1 | claim | 16.54 | 7.28 | 65/60 | 13/15 | 268,855 → 190,025 |
| 128 | 1 | leave | 642.51 | 149.49 | 3251/3131 | 659/791 | 36,386,215 → 26,278,885 |
| 128 | 1 | join | 659.94 | 157.61 | 3258/3138 | 662/795 | 36,688,385 → 26,370,705 |
| 3 | 64 | accrue | 8.63 | 4.07 | 32/33 | 8/9 | 26,255 → 16,675 |
| 3 | 64 | claim | 16.31 | 7.21 | 65/60 | 13/15 | 270,875 → 190,065 |
| 3 | 64 | leave | 29.34 | 11.71 | 131/131 | 35/41 | 1,241,930 → 934,760 |
| 3 | 64 | join | 31.04 | 12.58 | 133/142 | 37/46 | 1,300,840 → 987,130 |

| Members | Files | Cleanup calls | Total before (ms) | Total scalar (ms) | Slowest scalar call (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 3 | 1 | 1 | 39.81 | 39.02 | 39.02 |
| 9 | 1 | 1 | 111.64 | 45.07 | 45.07 |
| 32 | 1 | 3 | 326.12 | 139.62 | 67.57 |
| 128 | 1 | 9 | 1192.62 | 396.73 | 58.06 |
| 3 | 16 | 1 | 352.45 | 136.25 | 136.25 |
| 3 | 64 | 3 | 1343.47 | 508.35 | 259.01 |

The storage facility lowers the cost while preserving the reward algorithm:
accrual/claims retain constant operation counts, membership changes still visit
the file's members, and cleanup uses the same number of bounded calls. No
membership cap, per-block host payout scan, packed reward record or
reward-specific runtime path was added. Further bulk-record facilities should be
justified by profiling rather than assumed necessary.

## Choosing a record layout

Use packing when the contract usually reads or replaces a small record as a
whole and one signer should fund the full record. For a handwritten Rust
record, opt in on the type:

```rust
#[derive(Clone, Storage)]
#[storage(packed)]
struct RewardAccount {
    weight: Integer,
    credit: Integer,
}
```

For a record declared in the root WIT world, use its kebab-case name:

```rust
contract!(name = "rewards", storage = "reward-account: packed;");
```

The WIT interface keeps its ordinary record fields. Persistent storage uses
one byte-list leaf with canonical field encodings in declaration order.
Supported fields are bool, u32, i32, u64, i64, Integer and Decimal. Declare
indexes on records with the default field layout.

With `use stdlib::*`, a map of packed values supports
`accounts.get_value(&key)` for a single point read, `accounts.set(&key, value)`
for a whole-record write, and `accounts.remove(&key)` for deletion. A direct
field model supports `try_load()`, `load()`, `set(value)` and `remove()`.
For an option or variant, use the enclosing setter to transition to another
case or to `None`. Removing the active variant payload directly leaves the
variant without a discriminant. An all-zero record is present. Use `try_load()` when deletion is possible.

Choose the layout before publishing. Publishing revised code creates a
different contract address with its own state. Moving existing data there
would require an explicit application operation.

## Four-field packed record measurements

The original test compared a regular map of records against a map of
hand-encoded byte lists. The regression now uses generated packed records. Both store the same four signed 256-bit integers at key 7. The
packed value concatenates four existing canonical integer encodings in field
order. Both cases start from the same runtime savepoint with the same funded
signers. The benchmark checks the values after replacement, update, deletion
and rollback.

The table reports call-budget fuel for the generated packed layout.

| Operation on one record | Separate fields, fuel | Packed, fuel |
| --- | ---: | ---: |
| Insert four fields | 286,903 | 240,700 |
| Read all fields | 75,998 | 50,275 |
| Read, increment and save all fields | 352,424 | 275,659 |
| Replace all fields | 286,398 | 240,195 |
| Read one field | 33,220 | 29,391 |
| Write one field | 93,061 | 244,991 |

Fuel is the call budget consumed in one local Wasm run. A paid operation’s call budget includes deposit
reservation. The benchmark prints execution and deposit fuel separately and
reports the system work for fee handling. The combined Get/Set counters
cover both the workload and the fee-handling calls. Views run through the normal
view entry point. These are measurements of this fixture and payload, not
estimates of an entire reward claim or block. The increment operation avoids
string conversion and is the closest comparison for in-contract read-modify-write.
The single-field view also includes the split map’s record-existence check.
This experiment covers a single fixed-size record and omits ranges, secondary
indexes and variable-length fields.

For the increment, packed user execution consumed 137,659 fuel versus 192,424
with separate fields. For the single-field write it consumed 106,991 versus
53,061. The rest of the reported call budgets for these operations was the
deposit reservation. An unsigned view appears under system fuel.

The ordinary record used four live rows totaling 160 key-and-value bytes;
the packed record used one row totaling 138 bytes. These counts exclude SQLite
page overhead, historical versions and the database’s derived indexes. Packing
preserves the 132 bytes of numeric payload and removes repeated row framing
and path bytes. The whole-record view made four value reads versus one.

Storage ownership also changes. When another signer edited only the credit
field, the ordinary layout assigned that signer a 40-gas storage deposit for
the field. In the packed layout the signer assumed the whole 138-gas deposit.
Whole-record writes are a plausible use when the fields are normally updated
together by the same payer. Keep independently updated or independently funded
fields separate. Packing also cannot eliminate one pending reward record for
each affected host. Evaluate that choice in the direct-at-expiry comparison.

The regression compares the Rust and WIT
record bytes with the original 132-byte encoding, checks the 138-gas deposit
transfer, and asserts that the packed map read issues one Get and zero Exists.
The direct field, option and variant cases use the same generated codec.

Reproduce from `core` with `cargo test --locked -p indexer --lib packed_record_costs -- --nocapture`.
