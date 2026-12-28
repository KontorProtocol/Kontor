import { writeFileSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generate } from "@kontor/sdk";

const here = path.dirname(fileURLToPath(import.meta.url));

export function generateNativeBindings(): void {
  const dir = path.join(here, "test", "__generated__");
  mkdirSync(dir, { recursive: true });
  const wit = readFileSync(
    path.join(here, "..", "native-contracts", "token", "wit", "contract.wit"),
    "utf8",
  );
  writeFileSync(path.join(dir, "token.ts"), generate(wit));
}

export default async function setup(): Promise<void> {
  generateNativeBindings();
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
