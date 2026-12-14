# V1 storage client guide

This guide covers the fresh V1 contract set. Use an SDK built from the same
interfaces as the network. The SDK generates the three bindings from the
native WIT during its build. These bindings include runtime-only methods.
Never submit calls that take a `core-context` in WIT, such as `slash`,
`setSigmaMin` or `generateChallengesForBlock`. A wallet cannot authorize
them and can still pay execution gas.

## Before creating an agreement

Reject files outside **1,024 to 104,857,600 bytes inclusive** before upload.
The pinned proof library can prepare smaller files. V1 rejects them. Do not
append bytes to make a user's file eligible, since that changes what is stored.

| Descriptor field | Requirement |
| --- | --- |
| `fileId` | 1 to 1,024 UTF-8 bytes. The agreement ID is exactly this string and must be unused. |
| `objectId`, `filename` | Each is 1 to 1,024 UTF-8 bytes. No prefix is required. |
| `nonce` | 0 to 4,096 bytes. Preserve the supplied bytes. |
| `root` | Exactly 32 bytes encoding a canonical little-endian field element. Reject values at or above the field modulus. |
| `originalSize` | Raw byte length before erasure coding. |
| `paddedLen` | Merkle leaves after encoding and padding. Collateral continues to use the committed size. |

A codeword encodes 231 data symbols of 31 bytes each into 255 symbols.
Round the number of codewords up, then round the total symbol count up
to a power of two. Files of 1,024 through 7,161 bytes have 256 leaves
(depth 8). A 7,162-byte file needs 512 leaves. The largest file needs
4,194,304 leaves (depth 22).

```ts
import { Filestorage, Nft, Staking, storagePaddedLength } from "@kontor/sdk/storage";

const files = session.bind(Filestorage.Contract, "filestorage@0.0");
const staking = session.bind(Staking.Contract, "staking@0.0");
const nft = session.bind(Nft.Contract, "nft@0.0");

if (storagePaddedLength(file.originalSize) !== file.paddedLen) {
  throw new Error("File size and encoded tree disagree");
}
const creation = await files.quoteCreate(file);
const join = await files.quoteCreateAndJoin(nodeId, file);
```

Here `file` is a `Filestorage.RawFileDescriptor` from file preparation and
`nodeId` is the host's signer ID as a bigint. Use `quoteJoin(nodeId, fileId)`
when the agreement already exists. Invalid descriptors fail before a fee,
slot or NFT is created. Handle the structured contract error instead of
matching its text. Invalid padding now returns `validation`. An empty
file ID still returns `message`. Keep the signer's liquid creation burn separate from
the host's admission floor. A successful NFT mint with storage pays the
creation fee once. A separate failed join leaves an earlier successful
creation intact even if bundled in the same transaction.

Quotes are observations. Another create can take the slot, and membership
can change the terms. Use [contextual reads](storage-portfolio.md#reading-a-quote)
when combining quotes for a decision. Compare the full snapshot, refresh
after a rollback, and expect execution to recheck all terms. A quote at
the last pending height can be stale by the next block.

## Before signing a join

1. Obtain the expected descriptor from the agreement or from the exact
   proposed create in a bundle. Keep it separate from local preparation.
2. Download the bytes and recompute the file metadata and root with the
   expected nonce and filename. Compare to the expected descriptor before
   replacing local metadata. A canonical root alone proves no possession.
3. Make the bytes durable before signing. For local files sync both the
   file and directory entry. For remote storage confirm persistence.
   Verify retained data again on rejoin after a restart.
4. Check the current admission floor against available stake. Check capacity
   for new files independently of proving for existing memberships. A
   replacement host uses the normal active-agreement join path. Resolve
   downloads from current, reachable members, excluding historical departures.

## Proof interoperability

Use [the shared vectors](../../core/indexer/src/runtime/filestorage/admission-vectors.json)
with `kontor-crypto 0.3.0` and `kontor-crypto-core 0.2.0`. Repeat `dataByte`
for `originalSize` bytes, decode the nonce and seed hex, and use the decimal
signer ID as the prover string. The 64-byte seed is reduced with the pinned
uniform field conversion. The fixture uses the eight regtest samples and
ledger slot zero. Compare the challenge ID, the little-endian field elements
in `publicInputs` (the initial public input vector for one file) and the
zero-based `firstLeaf` sampled by the challenge. The challenge ID binds the
file ID, nonce, sizes, root, seed, block height, sample count and prover.
It excludes the object ID and filename. Production
parameters use 100 samples per challenge. Read `getSChal()` on the target chain.

The scheduler targets **12 draws per continuously eligible file per 52,560
blocks**. It rounds the expected count stochastically, samples distinct
eligible agreements and selects uniformly among each file's live members.
An open challenge excludes the file from further draws. A file with no
live members cannot produce a challenge. Observed counts can therefore be
lower. The target is an expectation, not an annual quota.

Prove by the inclusive deadline, 2,016 blocks from issuance. Keep issued
obligations after departure. Submit distinct challenge IDs, at most 1,024
per proof. This matches the prover ceiling. Simulate for gas and transaction
size, split into smaller independently proven sets when needed, and leave
time to retry. A settled missed challenge is terminal. Do not resubmit it
or display it as proven.

## Withdrawals and history

Call `staking.getWithdrawalStatus(holder)` for the latest state. Map
`unbonded`, `bonded`, `unbonding`, `blocked` and `ready` to the current
account display. A known holder with zero stake differs from the specific
`no bonded stake` error for a missing account. Preserve other errors.
Show the maturity height, remaining blocks and estimated payout. Zero is
a valid estimate for a partial withdrawal.

| Blocker | Next action |
| --- | --- |
| `validation` | Leave validation and wait for the transition. |
| `active-service` | Inspect each file's exit quote and arrange replacement replicas if needed. |
| `inactive-membership` | Wait for activation or expiry. Leave expired pending agreements explicitly. |
| `storage-hold` | Check issued proof obligations through settlement. |

For a selected file, read `files.quoteLeave(nodeId, fileId)`. Display the
additional bond as the positive part of `ongoingFloor - stake` using exact
decimals. Show `retained`, replica counts and the blocker separately. A
blocked quote reports zero burn. Refresh the liquid fee after unblocking.
A full request prevents a top-up. Cancel it first, top up, leave, resolve
any holds, then request again with a fresh delay. Partial requests cannot
be cancelled. See [worked examples](storage-portfolio.md).

Build history from confirmed successful receipts. Use the receipt stream
with `contract`, `func` and `signer_id` filters for the holder's staking
calls. For example, add `contract=staking_0_0&func=withdraw-stake&signer_id=7`
to a stream request with a start position or cursor. Label `withdraw-stake` **Completed** with requested and paid amounts,
even for a zero payout. Label `cancel-unstake` **Cancelled**. Also read
`slash` results without the holder signer filter, since settlement invokes
them. Match `node-id` and a populated `cleared` to show exhaustion separately.
A missing request alone cannot establish the outcome. Discard rolled-back
receipts and refresh status, quotes and membership before resuming.
