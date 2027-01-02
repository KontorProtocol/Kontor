# Linker benchmark

Run the Linker benchmark workflow on a change to this directory or on manual dispatch. It uses separate runners for each variant and writes no production build caches or released artifacts. The scripts assume disposable CI checkouts. In particular the reproduction experiment creates a container Cargo configuration under `.build-cache`.

* Linux ARM64 compares the system linker with Rust's bundled LLD. macOS ARM64 compares Apple ld with the Mach-O driver of the same LLVM toolchain. Linux x64 already uses LLD and supplies the same reference execution for both comparisons.
* The first release qualification starts without compiled graph caches. On Linux it runs inside the usual qualification image. The second reuses the same runner and output directory and touches the node binary entry point to force a real relink. Each pass runs the full `qualify-node` command. The recorded backend must match the requested variant.
* The comparison job runs `compare-node` across all three platforms for each variant and cache state, then requires identical observation hashes across all four comparisons. Different linkers may produce different native executables.
* Two additional ARM64 runners run `tools/kontor build --check` twice each with the pinned Docker image. The container's Cargo configuration selects the driver for host tools only. The Wasm target retains its own linker. Both passes must reproduce the committed contracts and SDK. The second pass can legitimately have zero host links.

## Reading the measurements

Wall time covers the command, including compilation and any checks it runs. It excludes runner queue, image preparation, evidence packaging, and downstream comparison. Compare like cache states and check the runner versions in the job logs. The Actions job duration also includes setup and upload costs.

The driver times successful Cargo link invocations with a monotonic clock. It forwards compiler-driver queries with the same options so the node's provenance check can resolve the actual linker. Summed link time can overlap other work. Treat it as a diagnostic, never as a prediction of wall time saved. Peak link RSS is the largest individual driver invocation's high-water mark reported by wait4, in MiB. It excludes concurrent processes outside that invocation. The reproduction samples cover links inside the container.

Each workflow run supplies one observation per cell. Repeat before adopting a default, especially if the difference is small relative to variability in compilation, dependency downloads or qualification. Check both the slowest platform and total runner time.
