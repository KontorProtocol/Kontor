import { writeFileSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generate } from "@kontor/sdk";

const here = path.dirname(fileURLToPath(import.meta.url));

export function generateNativeBindings(): void {
  const dir = path.join(here, "test", "__generated__");
  mkdirSync(dir, { recursive: true });
  for (const name of ["token", "staking"]) {
    const wit = readFileSync(
      path.join(here, "..", "native-contracts", name, "wit", "contract.wit"),
      "utf8",
    );
    writeFileSync(path.join(dir, `${name}.ts`), generate(wit));
  }
}

/**
 * Generate `test/__generated__/counter.ts` from the test counter's WIT —
 * the publish-round-trip regtest deploys the counter wasm from JS and
 * binds the result.
 */
export function generateCounterBindings(): void {
  const counterWit = readFileSync(
    path.join(here, "..", "test-contracts", "counter", "wit", "contract.wit"),
    "utf8",
  );
  const dir = path.join(here, "test", "__generated__");
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, "counter.ts"), generate(counterWit));
}

export default async function setup(): Promise<void> {
  generateNativeBindings();
  generateCounterBindings();
  const resultsWit = readFileSync(
    path.join(here, "test/fixtures/call-results.wit"),
    "utf8",
  );
  writeFileSync(
    path.join(here, "test/__generated__/call-results.ts"),
    generate(resultsWit),
  );
  writeFileSync(
    path.join(here, "test/__generated__/pagination.ts"),
    generate(
      readFileSync(path.join(here, "test/fixtures/pagination.wit"), "utf8"),
    ),
  );
}
