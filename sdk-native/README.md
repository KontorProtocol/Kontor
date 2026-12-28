# @kontor/sdk-native

React Native (JSI) backend for [`@kontor/sdk`](../sdk). Provides the exact
same `KontorBackend` surface as the WASM component — BLS signing, `Inst`
(de)serialization, the `Wit` WAVE codec, and `numerics` — but backed by a
**native library** built from the same Rust source (`core/kontor-sdk-native`,
a UniFFI wrapper over `core/kontor-sdk`), because Hermes/JSC has no
`WebAssembly`.

Because it's the same Rust the indexer compiles, on-device bytes are
identical to the chain's verification path.

## How it fits together

```
core/kontor-sdk   (Rust BLS, Inst codec, Wit, numerics)
     ├── WASM component → @kontor/sdk (web/Node)
     └── core/kontor-sdk-native  → uniffi          → @kontor/sdk-native (RN)
                                   │
                        uniffi-bindgen-react-native
                                   ↓
                   JSI Turbo Module + TS bindings (SYNC)
```

`@kontor/sdk` selects this module automatically on React Native via the
`react-native` conditional export in its `package.json` (which points at
`dist/index.native.js`, a bundle that swaps the WASM boundary for this
package). Consumers just `import { KontorSession, Decimal } from "@kontor/sdk"`.

The calls are **synchronous** (JSI), matching the web API — `Decimal.add`,
`wit.encodeCall`, `blsSign` do not become Promises on mobile.

## Status

The Rust crates (`kontor-sdk` + `kontor-sdk-native`), the SDK-side
`react-native` wiring, this package's binding layer, and the Expo
integration are done: `src/index.ts` installs the Rust crate into the JS
runtime (`installRustCrate()` + uniffi `initialize()`) and re-shapes the
generated bindings into the `KontorBackend` surface. The generated
bindings are committed (the published package ships them) and CI fails if
they drift from what `npm run ubrn:generate` emits. Both native targets
build under `--profile mobile`: the Android `.so`s and the iOS
`KontorSdkNative.xcframework` (device `arm64` + simulator
`arm64`/`x86_64`).

Still to do, in a mobile dev environment:

1. **On-device smoke test** — an example app exercising sign/verify and
   the numerics round-trip on Hermes.

### Expo integration

`@kontor/sdk-native` is a standard React Native TurboModule: linking is
handled by React Native autolinking through the podspec (iOS) and
`build.gradle` (Android) on both bare and Expo apps — it does **not** ship
an `expo-module.config.json` (that would make Expo autolinking claim the
package without registering its plain `TurboReactPackage`, so the module
would be absent from the binary at runtime).

For Expo apps it additionally ships an `app.plugin.js` config plugin. Add
it to the app config —

```json
{ "expo": { "plugins": ["@kontor/sdk-native"] } }
```

— and `expo prebuild` raises the two floors the prebuilt binaries require:
iOS deployment target ≥ 15.1 and Android `minSdkVersion` ≥ 24 (it only ever
raises them, never lowers a higher app target). Bare React Native apps set
the deployment target / minSdk by hand.

## Building

Binding generation and packaging require `jq` to read Cargo's target-directory metadata.

```bash
# One-time tooling
cargo install cargo-ndk                 # Android cross-linking
npm install                             # pulls the `ubrn` CLI (see version note)

# Generate bindings and compile native libs (Xcode for iOS, ANDROID_NDK_HOME for Android)
npm run build:mobile            # or: ./build-mobile.sh ios | android
```

Both generation and packaging use Cargo's target directory, including
`CARGO_TARGET_DIR` overrides. Cargo resolves relative paths from `core/`.
To regenerate just the TS/C++ bindings, run `npm run ubrn:generate`.
If you've already generated and checked them, use
`./build-mobile.sh --skip-generate ios` or the equivalent for Android.

Binaries are built with `--profile mobile` (defined in `core/Cargo.toml`):
release + thin LTO + `codegen-units=1` + stripped symbols. We ship the
**pre-linked `cdylib`** — a dynamic `.so` (Android) / dynamic-framework
xcframework (iOS) — not the `staticlib` `.a`. A static archive carries
every object of the crate and all its deps (blst, serde_json, wit-parser,
and a whole TypeScript compiler pulled in transitively) with no dead-code
elimination until the consumer's link (~80 MB per iOS slice, ~1.2 GB
unpacked across all ABIs); the linked cdylib is DCE'd and stripped down to
~3 MB per slice, keeping the published package around ~20 MB. The published
npm package must contain the binaries — `prepack` refuses to pack if they
are missing.

### Gotchas learned during setup

- **`uniffi-bindgen-react-native` is an npm package, not a cargo crate.** It ships
  the `ubrn` CLI. `cargo install uniffi-bindgen-react-native` does NOT work.
- **Version must match the `uniffi` crate.** `core/kontor-sdk-native` pins
  `uniffi = "0.31.2"` and this package pins `ubrn` `0.31.0-7`, which share the
  UniFFI 0.31 metadata ABI. Recheck ABI compatibility and regenerate bindings
  when either changes. The generator's `-N` release suffix is independent of
  the Rust crate's patch version.
- **Run `ubrn` from an interactive terminal.** In a headless / non-TTY context
  (background job, some CI shells) the CLI can hang with no output on first run.
  Locally, run it directly in your shell; in CI, allocate a TTY if needed.
- **Node LTS.** Use the Node 24 version pinned in `tools/build.json` for builds and CI.
- **clap debug_assert.** ubrn 0.31.0-7's cli.cjs runs `cargo run` (debug), and with
  clap 4.6 that panics on a `#[clap(long, default_value = "false")]`-on-bool arg
  (`Argument 'native_bindings' is positional ... but action is SetTrue`). The npm
  scripts prepend `CARGO_PROFILE_DEV_DEBUG_ASSERTIONS=false` to disable dev
  debug-assertions and neutralize it — no ubrn source patch needed.
- **Android NDK** was found at `~/Library/Android/sdk/ndk/<version>`; set
  `ANDROID_NDK_HOME` to it. **iOS** needs full **Xcode** (Command Line Tools
  alone lack the iphoneos SDK).
- **`build-mobile.sh` bypasses `ubrn build`.** ubrn's platform build
  assembles the *static* archive (and on cargo-ndk ≥ 4 also trips over the
  `--no-strip` flag ubrn 0.29.x passes). The script instead compiles the
  cdylib per target with `cargo` / `cargo ndk` directly and assembles the
  shared artifacts itself: the `.so`s into `jniLibs/`, and the iOS dylibs
  into dynamic `.framework` bundles wrapped in the xcframework.

`./build-mobile.sh ios` is verified locally: it produces
`KontorSdkNative.xcframework` (8.6 MB — device `arm64` + simulator
`arm64`/`x86_64`, `@rpath` install name, 133 uniffi FFI symbols exported).
The Android `.so` build and the full on-device link/load run in CI (which
also reports the shipped artifact sizes) — see
`.github/workflows/mobile.yml`.
