/**
 * `KontorBackend` — the contract every backend implementation must
 * satisfy.
 *
 * This is the exact on-device runtime surface the SDK consumes from the
 * Rust core: BLS key material + signing, `Inst` (de)serialization, the
 * `Wit` WAVE codec, and `numerics` arithmetic. The web/Node backend
 * (`backend.web.ts`) fulfils it with the jco WASM component; the planned
 * React Native backend (`backend.native.ts`, `@kontor/sdk-native`) will
 * fulfil the *same* shape with a native module built from the same Rust
 * crate — see the mobile plan.
 *
 * Dev-time-only helpers (`Wit.parse()`, `validateWit`) are deliberately
 * absent: they run on the developer machine (codegen / CLI), never
 * on-device, so they stay bound to the WASM component at their call sites
 * and are not part of this backend contract.
 *
 * Types are sourced from the jco-generated component declarations so this
 * interface stays in lockstep with the Rust world definition
 * (`core/kontor-sdk/wit/root.wit`).
 */
import type { Wit as ComponentWit } from "../component/interfaces/root-component-wit-codec.js";
import type * as ComponentNumerics from "../component/interfaces/root-component-numerics.js";

/** The numerics namespace surface (Integer/Decimal ops + record types). */
export type NumericsApi = typeof ComponentNumerics;

/**
 * The runtime slice of the `Wit` codec a backend must expose. Every
 * generated contract instantiates one per WIT document and calls
 * `encodeCall` / `decodeResult` on it (see `contract-base.ts`). `parse`
 * is codegen-only and not required on-device.
 */
export type WitCodec = Pick<ComponentWit, "encodeCall" | "decodeResult">;

/** Constructs a per-contract WAVE codec from a WIT source string. */
export type WitConstructor = new (text: string) => WitCodec;

/** The full jco component module — the reference implementation's shape. */
type Component = typeof import("../component/kontor-sdk.js");

/**
 * Jco adds its own lifecycle helpers under `_util`. Native backends do not
 * host a WebAssembly component. WIT validation and parsing run at build time.
 * The codec is reintroduced below with just its on-device methods.
 */
type ComponentOnly = "_util" | "validateWit" | "witCodec";

/** New runtime exports from the WIT world must also be implemented by native. */
export type KontorBackend = Omit<Component, ComponentOnly> & {
  /** Per-WIT WAVE codec constructor (`new Wit(witText)`), runtime methods only. */
  witCodec: { Wit: WitConstructor };
};
