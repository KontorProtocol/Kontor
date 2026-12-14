/**
 * `KontorTransport` is the chain-side I/O surface consumed by
 * `KontorSession`. Four operations — three on instruction bundles plus
 * one for view-context queries:
 *
 *   - `view(contract, wave)`   — read-only query against a `view-context`
 *                                function. Single contract, single wave
 *                                expression. Returns the WAVE-encoded
 *                                result.
 *
 *   - `inspect(insts)`         — static analysis on a wire-Insts bundle.
 *                                No execution against state, just "what
 *                                does Kontor see in this bundle?"
 *                                Cheap, useful for previews.
 *
 *   - `simulate(insts)`        — sandboxed live execution. Runs the
 *                                ops against current chain state in a
 *                                throwaway transaction. Returns real
 *                                predicted per-Inst outcomes including
 *                                gas used.
 *
 *   - `submit(insts)`          — for-real broadcast. Composes the
 *                                Bitcoin tx, signs via the session's
 *                                account, submits, waits for indexer
 *                                inclusion, returns per-Inst outcomes.
 *
 * For inspect/simulate/submit the transport is responsible for any tx
 * composition — callers (Session, Inst, Insts) stay at the Insts
 * level. The indexer's underlying endpoints take Bitcoin tx hex; the
 * HttpTransport hides that.
 *
 * `WireInst` / `WireInsts` are aliases for the auto-generated wire
 * types in `bindings.d.ts` — the names collide with the SDK-level
 * `Inst<T>` / `Insts<T>` classes (rich PromiseLike wrappers with
 * decoders), so the wire shapes get the `Wire` prefix wherever they
 * appear together.
 */
import type { Transaction } from "@scure/btc-signer";
import type {
  BroadcastReport,
  PendingSubmission,
} from "./transport/submission.js";

import type { ContractAddress } from "./canonical/ContractAddress.js";
import type { ContractError } from "./errors.js";
import type { ContractProvenance, ProvenanceEntry } from "./provenance.js";
import type { ExtraOutput } from "./outputs.js";
import type { ExecutionCoordinates } from "./confirmation.js";
import type {
  ProtocolSnapshot,
  SimulationReport,
  ViewSnapshot,
} from "./protocol.js";
import type {
  ComposeOutputs,
  FootprintResponse,
  Inst as WireInst,
  Insts as WireInsts,
  OpStatus,
  Reveal,
  SignerResponse,
} from "./bindings.js";

export type { WireInst, WireInsts, OpStatus };

/**
 * A funding UTXO a Build participant can spend in its commit tx. Higher-
 * level flows fetch these via `KontorTransport.utxos()` and feed them
 * into `CommitSource.Build.funding` as `Funding.Ids`.
 */
export interface Utxo {
  txid: string;
  vout: number;
  /** Value in satoshis. */
  value: bigint;
  /** ScriptPubKey hex (for PSBT input building). */
  scriptPubKey: string;
}

/**
 * Per-Inst outcome as the transport layer surfaces it: the WAVE-encoded
 * result string (decoded by the SDK layer into the user's typed value)
 * plus telemetry (`status`, `gas`, optional `error`). A ContractErr status
 * retains its WIT error value; other failures and void functions have no value.
 */
export interface OpResultRaw {
  /** Persisted receipt metadata at read time; absent for provisional simulation. */
  coordinates?: ExecutionCoordinates;
  status: OpStatus;
  gas: bigint;
  error?: string;
  /** WAVE-encoded result, including `err(...)` for ContractErr outcomes. */
  value?: string;
  /** The function this op invoked (e.g. `transfer`). */
  func: string;
  /** Contract the op ran on, wire form (`name_height_txIndex`). */
  contract: string;
  /**
   * The op's position in the broadcast tx — Bitcoin input index and
   * op index within that input. For a single-Inst `submit` the user's
   * op is `(0, 0)`; `wait()` selects on these.
   */
  inputIndex: number | null;
  opIndex: number | null;
}

/**
 * Per-Inst outcome at the SDK level: same shape as `OpResultRaw` but
 * the `value` field is the typed value, produced by the Inst's
 * decoder. Returned by `inst.submit()` / `.simulate()` / `.inspect()`
 * for callers who want telemetry. A decoded outer err lives in
 * `contractError`; `await inst` returns `T` or throws the failure.
 */
export interface OpResult<T> {
  /** Persisted receipt metadata at read time; absent for provisional simulation. */
  coordinates?: ExecutionCoordinates;
  status: OpStatus;
  gas: bigint;
  error?: string;
  value?: T;
  /** Structured contract-returned error, retained alongside execution telemetry. */
  contractError?: ContractError;
}

/** Result of broadcasting a tx — just the txid. The per-Inst outcomes
 * are surfaced later, asynchronously, by the session's results poller
 * (the tx may take minutes to land). Keeping `submit` broadcast-only
 * is what makes the submit/wait split possible at the SDK level. */
export interface BroadcastResult {
  txid: string;
}

export interface KontorTransport {
  /**
   * View-context call. The indexer runs `wave` against `contract`
   * with no state mutation and returns the WAVE-encoded result.
   * Not bundled, not signed, not broadcast — just an RPC.
   */
  view(contract: ContractAddress, wave: string): Promise<string>;
  viewWithContext?(
    contract: ContractAddress,
    wave: string,
  ): Promise<ViewSnapshot>;

  /**
   * Look up a signer by `identifier` — numeric `signer_id`, 64-char
   * x-only pubkey hex, or 192-char BLS pubkey hex. Returns the
   * registry row (`signer_id`, `x_only_pubkey`, `bls_pubkey`,
   * `next_nonce`). `null` when no row exists. Used by the aggregate
   * flow to source the contributor's current `next_nonce`.
   */
  signer(identifier: string): Promise<SignerResponse | null>;

  /**
   * A signer's storage-deposit footprint — the token deposit they collateralize
   * (their floor) and how many live bytes they're responsible for, broken down by
   * contract. `identifier` is the same shape as `signer()`. `null` if no such
   * signer; an existing signer with no deposited storage returns zeroed totals.
   */
  signerFootprint(identifier: string): Promise<FootprintResponse | null>;

  /**
   * A contract's append-only build-provenance log, oldest first (the last
   * entry is the current claim). Empty if the contract has no provenance.
   */
  provenance(contract: ContractAddress): Promise<ProvenanceEntry[]>;

  /** Publication claims and protocol-selected artifact from one node snapshot. */
  contractProvenance?(contract: ContractAddress): Promise<ContractProvenance>;

  /**
   * Static analysis on a wire-Insts bundle. Does not execute against
   * chain state — just parses what Kontor would extract. Returns
   * per-Inst outcomes directly (no broadcast, synchronous).
   */
  inspect(insts: WireInsts): Promise<OpResultRaw[]>;

  /**
   * Sandboxed live execution. Runs the bundle's ops against current
   * chain state in a throwaway transaction and returns real predicted
   * outcomes directly (no broadcast). More expensive than `inspect`
   * but accurate.
   */
  simulate(insts: WireInsts): Promise<OpResultRaw[]>;

  /** Provenance from the same admission that executes the simulation. */
  simulateWithContext?(
    insts: WireInsts,
  ): Promise<SimulationReport<OpResultRaw>>;

  /** Installed support and current canonical/ordering contexts, without signing. */
  protocol?(): Promise<ProtocolSnapshot>;

  /**
   * For-real broadcast. Composes the Bitcoin tx, signs via the
   * session's account, broadcasts to the mempool, and returns the
   * txid. Does NOT wait for inclusion — per-Inst outcomes are
   * resolved later by the session's results poller. This keeps
   * `submit` fast and lets callers see the txid before the tx lands.
   *
   * `opts.extraOutputs` appends caller-supplied rider outputs (e.g. a
   * marketplace fee) to the reveal, after the account's change output.
   */
  submit(
    insts: WireInsts,
    opts?: { extraOutputs?: ExtraOutput[] },
  ): Promise<BroadcastResult>;

  /**
   * Combined compose: build any commits required by Build participants,
   * then build the reveal PSBT. All-Existing Reveals skip commit building.
   * Used by the attach/detach runtime to assemble the full commit/reveal
   * package in one call.
   */
  compose(reveal: Reveal): Promise<ComposeOutputs>;

  /**
   * Broadcast already-signed raw transactions — in dependency order
   * (commit, reveal, …) — as one package. Used by the attach/detach
   * runtime, which builds its txs (e.g. the seller's pre-signed detach
   * PSBT, the buyer's swap reveal) outside the generic `submit` path.
   */
  broadcast(transactions: string[]): Promise<BroadcastReport>;

  /** Recover unresolved publications even if the original error was discarded. */
  pendingSubmissions(): readonly PendingSubmission[];

  /**
   * Compose a Reveal and sign all participant inputs that belong to
   * this transport's account, returning the prepared package. Pure:
   * does NOT broadcast and does NOT update funding tracking. Callers
   * that spend funding should use `submitReveal` to own the reservation
   * through preparation, publication and recovery.
   *
   * `submit` is the simple-Reveal shorthand (single Build participant
   * with Change). Higher-level flows (attach: ChainedEnvelope +
   * Change; marketplace: multi-participant) build their own Reveal
   * and route through this.
   *
   * Returns the reveal as a parsed `Transaction` (NOT an extracted-tx
   * hex) because only inputs owned by this transport's account are
   * finalized — foreign inputs (e.g. a seller's pre-signed escrow on
   * a marketplace swap) are left untouched for the caller to fill in
   * before extracting. Common single-owner callers do
   * `hex.encode(revealTx.extract())` immediately; mixed-signer
   * callers inject the foreign witness first.
   */
  composeAndSign(
    reveal: Reveal,
    fundingUtxos: Utxo[] | undefined,
  ): Promise<{
    commitHexes: string[];
    revealTx: Transaction;
    composed: ComposeOutputs;
  }>;

  /**
   * Reserves a per-submission funding lease and hands its candidates to `prepare`
   * (which shapes the Reveal, compose+signs via `composeAndSign`, and may
   * inject a foreign reveal witness on `revealTx`), then extracts,
   * broadcasts `[...commitHexes, revealHex]` as a Bitcoin package, and
   * settles the lease with what was spent and the change on acceptance.
   * Preparation failures release the lease. Uncertain publication retains it
   * in a recovery handle with the exact signed bytes and optional prepared value.
   *
   * Multi-commit (0..N) is supported in the API shape; today every SDK
   * flow has 0 or 1 commits (`revoke` is the no-commit case).
   */
  submitReveal<T = undefined>(
    prepare: (utxos: Utxo[]) => Promise<{
      commitHexes: string[];
      revealTx: Transaction;
      composed: ComposeOutputs;
      value?: T;
    }>,
  ): Promise<{
    result: BroadcastResult;
    commitHexes: string[];
    revealHex: string;
    composed: ComposeOutputs;
    value?: T;
  }>;
}
