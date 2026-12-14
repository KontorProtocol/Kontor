import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { generate } from "@kontor/sdk";

// Use the public generator so the bindings resolve the app's web or native SDK.
mkdirSync("storage/generated", { recursive: true });
for (const name of ["filestorage", "staking", "nft"]) {
  const wit = readFileSync(
    `../native-contracts/${name}/wit/contract.wit`,
    "utf8",
  );
  writeFileSync(`storage/generated/${name}.ts`, generate(wit));
}
