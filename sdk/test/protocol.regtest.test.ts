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
import { Filestorage, Staking, Nft } from "@kontor/sdk/storage";
import vectors from "../../core/indexer/src/runtime/filestorage/admission-vectors.json";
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
    const files = session.bind(Filestorage.Contract, storage);
    const nft = session.bind(Nft.Contract, "nft@0.0");
    const v = vectors.prepared;
    const fromHex = (hex: string) =>
      hex.match(/../g)!.map((pair) => parseInt(pair, 16));
    const file = {
      fileId: v.fileId,
      objectId: v.objectId,
      filename: v.filename,
      nonce: fromHex(v.nonceHex),
      root: fromHex(v.rootHex),
      originalSize: BigInt(v.originalSize),
      paddedLen: BigInt(v.paddedLen),
    };
    const terms = await files.quoteCreate(file);
    const join = await files.quoteCreateAndJoin(7n, file);
    expect(join.ledgerIndex).toBe(terms.ledgerIndex);
    expect(join.base.toString()).toBe(terms.base.toString());
    expect(terms.burn.toString()).not.toBe("0");
    expect(await files.getCTarget()).toBe(12n);
    expect(await files.getBlocksPerYear()).toBe(52560n);
    expect(await nft.getInfo("missing-admission-test")).toBeNull();
    for (const { field, bytes, valid } of vectors.fields) {
      const value =
        field === "nonce" || field === "root"
          ? Array(bytes).fill(field === "root" ? 255 : 0)
          : "é".repeat(Math.floor(bytes / 2)) + "x".repeat(bytes % 2);
      const result = files.quoteCreate({ ...file, [field]: value });
      if (valid)
        expect((await result).base.toString()).toBe(terms.base.toString());
      else
        await expect(result).rejects.toMatchObject({
          name: "ContractError",
          functionName: "quote-create",
        });
    }
    const bytes = JSON.stringify(Array(32).fill(1));
    const descriptor = `{file-id: "quote", object-id: "sample", nonce: ${bytes}, root: ${bytes}, padded-len: 256, original-size: 1024, filename: "file.txt"}`;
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
    const staking = session.bind(Staking.Contract, "staking@0.0");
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
