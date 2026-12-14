import { expect, inject, test } from "vitest";
import {
  ContractAddress,
  Decimal,
  KontorSession,
  LocalKey,
  inMemoryFunding,
} from "@kontor/sdk";
import { connectRegtest } from "@kontor/sdk/regtest";
import { Contract as Token } from "./__generated__/token.js";
import { Contract as Staking } from "./__generated__/staking.js";
import "./regtest-context.js";

test("protocol discovery, view and contextual simulation use the running node", async () => {
  const regtest = connectRegtest(inject("regtest"));
  const { signing, fundingUtxo } = regtest.accounts[8]!;
  const recipient = LocalKey.fromPrivateKey({
    privateKey: "44".repeat(32),
    chain: regtest.chain,
  }).identity.holderRef;
  const session = new KontorSession({
    chain: regtest.chain,
    signing,
    funding: inMemoryFunding([fundingUtxo]),
  });
  try {
    await session.ready();
    const snapshot = await session.getProtocol();
    expect(snapshot.canonical?.protocol.installed).toBe(true);
    expect(snapshot.canonical?.protocol.protocol_number).toBe("1");
    const storage = new ContractAddress("filestorage", 0n, 0n);
    const bytes = JSON.stringify(Array(32).fill(1));
    const descriptor = `{file-id: "quote", object-id: "sample", nonce: ${bytes}, root: ${bytes}, padded-len: 16, original-size: 100, filename: "file.txt"}`;
    const creation = await session.viewWithContext(
      storage,
      `quote-create(${descriptor})`,
    );
    expect(creation.value).toContain(
      `height: ${creation.context.bitcoin_height},`,
    );
    expect(creation.value).toContain("burn:");
    const quote = await session.viewWithContext(
      storage,
      `quote-create-and-join(7, ${descriptor})`,
    );
    expect(quote.context.protocol_id).toBe(
      snapshot.canonical?.protocol.protocol_id,
    );
    expect(quote.context.execution_definition).toBe(
      snapshot.canonical?.protocol.execution_definition,
    );
    expect(quote.context.simulation_height).toBeNull();
    expect(quote.value).toContain(`height: ${quote.context.bitcoin_height},`);
    expect(quote.value).toContain("admission-floor:");
    const staking = session.bind(Staking, "staking@0.0");
    const [validator] = await staking.getActiveSet();
    expect(validator).toBeDefined();
    const status = await staking.getWithdrawalStatus(validator!.xOnlyPubkey);
    expect(status.blocker).toBe("validation");
    expect(status.bonded.toString()).toBe(validator!.stake.toString());
    expect(status.pending).toBeNull();
    const token = session.bind(Token, "token@0.0");
    const before = await token.balance(recipient);
    const preview = await token
      .transfer(recipient, Decimal.from("1"))
      .simulateWithContext();
    expect(preview.result.status).toBe("Ok");
    expect(preview.result.value?.amt.toString()).toBe("1");
    expect(preview.context.protocol_id).toBe(
      snapshot.canonical?.protocol.protocol_id,
    );
    expect((await token.balance(recipient))?.toString()).toBe(
      before?.toString(),
    );
  } finally {
    session.close();
  }
});
