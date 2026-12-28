/**
 * `@kontor/sdk-native`: the React Native (JSI) backend for `@kontor/sdk`.
 *
 * Installs the native TurboModule and binds the uniffi-generated bindings
 * (`./generated/kontor_sdk_native`) through the pure adapter factory in
 * `./adapter` so `sdk/src/backend/backend.native.ts` can `export * from` here.
 *
 * The compile-time proof that this satisfies `KontorBackend` lives in
 * `sdk/src/backend/backend.native.ts` and is checked in mobile CI.
 */
import installer from "./generated/spec/NativeKontorSdkNative";
import * as gen from "./generated/kontor_sdk_native";
import { createNativeBackend } from "./adapter";

// Install the Rust crate into the JS runtime and run uniffi self-checks
// (contract version + per-function checksums). Both are idempotent so
// Metro reloads remain safe; without them, every `gen.*` call throws.
installer.installRustCrate();
gen.default.initialize();

const backend = createNativeBackend(gen);

export const {
  numerics,
  witCodec,
  serializeInst,
  deserializeInst,
  blsSecretKeyGen,
  blsSecretFromSeedEip2333,
  blsPubkeyFromSecret,
  blsSign,
  blsVerify,
  aggregateSigningMessage,
  blsAggregateSignatures,
} = backend;
