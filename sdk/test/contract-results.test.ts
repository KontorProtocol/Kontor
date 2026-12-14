import { afterEach, expect, test, vi } from "vitest";
import {
  ContractAddress,
  ContractError,
  Decimal,
  HolderRef,
  KontorSession,
  TransportError,
  signet,
  type KontorTransport,
  type Signing,
} from "@kontor/sdk";
import type { OpResultRaw } from "../src/json-codec.js";
import type { ChainEvent } from "../src/events.js";
import { Contract as Token } from "./__generated__/token.js";
import { Filestorage, Staking, storagePaddedLength } from "@kontor/sdk/storage";
import vectors from "../../core/indexer/src/runtime/filestorage/admission-vectors.json";
import { Contract as CallResults } from "./__generated__/call-results.js";

const address = new ContractAddress("token", 0n, 0n);
const signing: Signing = {
  identity: {
    xOnlyPubKey: "00".repeat(32),
    address: "tb1pstub",
    holderRef: HolderRef.core(),
  },
  psbt: async () => {
    throw new Error("unexpected signing");
  },
};
const sessions: KontorSession[] = [];
afterEach(() => {
  sessions.splice(0).forEach((session) => session.close());
  vi.restoreAllMocks();
});

function setup(
  responses: Record<string, string> = {},
  outcomes: OpResultRaw[] = [],
) {
  const submit = vi.fn(async () => ({ txid: "tx-results" }));
  const transport = {
    view: vi.fn(async (_address: ContractAddress, expr: string) => {
      const name = expr.slice(0, expr.indexOf("("));
      if (!(name in responses)) throw new Error(`unexpected view: ${expr}`);
      return responses[name];
    }),
    simulate: async () => outcomes,
    inspect: async () => outcomes,
    submit,
  } as unknown as KontorTransport;
  const session = new KontorSession({
    chain: signet,
    signing,
    transport: () => transport,
  });
  sessions.push(session);
  const closed = vi.fn();
  vi.spyOn(session, "events").mockImplementation(
    async function* (): AsyncIterableIterator<ChainEvent> {
      try {
        yield {
          kind: "tx",
          resumeToken: "fixture-token",
          txid: "tx-results",
          id: 1,
          height: 1n,
          txIndex: 0,
          executionHeight: 1n,
          confirmedHeight: null,
          confirmedBitcoinTxIndex: null,
          batchHeight: null,
          outcomes,
        };
      } finally {
        closed();
      }
    },
  );
  return {
    session,
    transport,
    submit,
    closed,
    token: session.bind(Token, address),
    results: session.bind(CallResults, address),
  };
}

function outcome(
  value: string | undefined,
  status: OpResultRaw["status"] = "Ok",
  opIndex = 0,
): OpResultRaw {
  return {
    status,
    value,
    gas: 12n,
    func: "set-flag",
    contract: "token_0_0",
    inputIndex: 0,
    opIndex,
  };
}

test("outer result aliases unwrap while option and ok/err-shaped data retain their meaning", async () => {
  const responses = {
    "maybe-value": "ok(some(9007199254740993))",
    outcome: '%err("ordinary data")',
    "wrapped-outcome": 'ok(%err("ordinary data"))',
    "check-flag": "ok",
  };
  const { results } = setup(responses);
  expect(await results.maybeValue()).toBe(9007199254740993n);
  responses["maybe-value"] = "ok(some(0))";
  expect(await results.maybeValue()).toBe(0n);
  responses["maybe-value"] = "ok(none)";
  expect(await results.maybeValue()).toBeNull();
  expect(await results.checkFlag()).toBeUndefined();
  expect(await results.outcome()).toEqual({
    kind: "err",
    value: "ordinary data",
  });
  expect(await results.wrappedOutcome()).toEqual({
    kind: "err",
    value: "ordinary data",
  });
  responses["maybe-value"] = 'err(overflow("u64"))';
  await expect(results.maybeValue()).rejects.toMatchObject({
    data: { kind: "overflow", value: "u64" },
    functionName: "maybe-value",
    contract: address,
  });
});

test("transport and malformed-response errors are not treated as contract return values", async () => {
  const { results, transport } = setup({ "check-flag": "not-wave(" });
  await expect(results.checkFlag()).rejects.toThrow();
  const error = new TransportError("offline");
  vi.mocked(transport.view).mockRejectedValue(error);
  await expect(results.checkFlag()).rejects.toBe(error);
});

test("awaiting a generated write throws its structured error and closes its event stream", async () => {
  const { token, submit, closed } = setup({}, [
    outcome('err(message("insufficient funds"))', "ContractErr"),
  ]);
  const call = token
    .transfer(HolderRef.core(), Decimal.from("1"))
    .withGasLimit(123n);
  const error = await Promise.resolve(call).catch((error: unknown) => error);
  expect(error).toBeInstanceOf(ContractError);
  expect(error).toMatchObject({
    data: { kind: "message", value: "insufficient funds" },
    contract: address,
    functionName: "transfer",
  });
  expect(submit).toHaveBeenCalledOnce();
  expect(closed).toHaveBeenCalledOnce();
});

test("simulate, inspect, and submitted wait retain contract errors alongside telemetry", async () => {
  const { results, submit, closed } = setup({}, [
    outcome('err(message("rejected"))', "ContractErr"),
  ]);
  const call = results.setFlag();
  const simulation = await call.simulate();
  const inspection = await call.inspect();
  expect(submit).not.toHaveBeenCalled();
  const submitted = await call.submit();
  expect(submitted.txid).toBe("tx-results");
  const confirmed = await submitted.wait();
  for (const result of [simulation, inspection, confirmed]) {
    expect(result.status).toBe("ContractErr");
    expect(result.gas).toBe(12n);
    expect(result.value).toBeUndefined();
    expect(result.contractError).toBeInstanceOf(ContractError);
    expect(result.contractError?.data).toEqual({
      kind: "message",
      value: "rejected",
    });
  }
  expect(closed).toHaveBeenCalledOnce();
});

test("successful unit results resolve to undefined for single calls and batches", async () => {
  const { session, results } = setup({}, [
    outcome("ok"),
    outcome('%err("ordinary data")', "Ok", 1),
  ]);
  expect(await results.setFlag()).toBeUndefined();
  expect(
    await session.bulk(
      results.setFlag(),
      results.echoOutcome({ kind: "err", value: "ordinary data" }),
    ),
  ).toEqual([undefined, { kind: "err", value: "ordinary data" }]);
});

test("batches also accept successful instructions with no encoded return value", async () => {
  const { session, results } = setup({}, [
    outcome(undefined),
    outcome("ok", "Ok", 1),
  ]);
  expect(await session.bulk(session.issuance(), results.setFlag())).toEqual([
    undefined,
    undefined,
  ]);
});

test("batch diagnostics retain every slot while ordinary await throws the structured error", async () => {
  const { session, results, submit, closed } = setup({}, [
    outcome('err(message("rejected"))', "ContractErr"),
    outcome("ok", "Ok", 1),
  ]);
  const batch = session.bulk(results.setFlag(), results.setFlag());
  const simulated = await batch.simulate();
  expect(simulated[0].contractError?.data).toEqual({
    kind: "message",
    value: "rejected",
  });
  expect(simulated[1]).toMatchObject({
    status: "Ok",
    gas: 12n,
    value: undefined,
  });
  const submitted = await batch.submit();
  const confirmed = await submitted.wait();
  expect(confirmed).toEqual(simulated);
  await expect(Promise.resolve(batch)).rejects.toMatchObject({
    name: "ContractError",
    data: { kind: "message", value: "rejected" },
    functionName: "set-flag",
  });
  expect(submit).toHaveBeenCalledTimes(2);
  expect(closed).toHaveBeenCalledTimes(2);
});

test("execution failures without a WIT value still reject single calls and batches", async () => {
  const { session, results } = setup({}, [
    { ...outcome(undefined, "Trap"), error: "unreachable" },
  ]);
  await expect(Promise.resolve(results.setFlag())).rejects.toMatchObject({
    name: "ContractError",
    details: "unreachable",
  });
  await expect(
    Promise.resolve(session.bulk(results.setFlag())),
  ).rejects.toBeInstanceOf(ContractError);
});

test("structured error data preserves bigint values when rendering its message", () => {
  const data = { amount: 9007199254740993n };
  const error = new ContractError("failed", { data });
  expect(error.data).toBe(data);
  expect(error.message).toContain("9007199254740993");
});

function decimal(amount: string) {
  const raw = Decimal.from(amount).toRaw();
  return `{r0: ${raw.r0}, r1: ${raw.r1}, r2: ${raw.r2}, r3: ${raw.r3}, sign: ${raw.sign}}`;
}

test("withdrawal status and settlement preserve partial amounts, zero payouts and limits", async () => {
  const request = `{kind: partial(${decimal("100")}), matures-at: 2128}`;
  for (const [bonded, paid, result] of [
    ["320", "100", "full"],
    ["260", "60", "partial"],
    ["200", "0", "zero"],
  ] as const) {
    const limit = result === "full" ? "none" : "some(available-stake)";
    const { session } = setup(
      {
        "get-withdrawal-status": `ok({height: 2128, state: ready, bonded: ${decimal(bonded)}, required-to-remain: ${decimal("200")}, surplus: ${decimal(String(Number(bonded) - 200))}, pending: some(${request}), remaining-blocks: 0, estimated-payout: some(${decimal(paid)}), blocker: none})`,
      },
      [
        {
          ...outcome(
            `ok({request: ${request}, requested: ${decimal("100")}, paid: ${decimal(paid)}, bonded-before: ${decimal(bonded)}, required-to-remain: ${decimal("200")}, outcome: ${result}, limit: ${limit}})`,
          ),
          contract: "staking_0_0",
          func: "withdraw-stake",
        },
      ],
    );
    const staking = session.bind(Staking.Contract, "staking@0.0");
    const status = await staking.getWithdrawalStatus("7");
    expect(status.pending?.kind.kind).toBe("partial");
    expect(status.pending?.maturesAt).toBe(2128n);
    expect(status.estimatedPayout?.toString()).toBe(paid);
    const receipt = await staking.withdrawStake().withGasLimit(100000n);
    expect(receipt.request).toEqual(status.pending);
    expect(receipt.requested.toString()).toBe("100");
    expect(receipt.bondedBefore.toString()).toBe(bonded);
    expect(receipt.requiredToRemain.toString()).toBe("200");
    expect(receipt.paid.toString()).toBe(paid);
    expect(receipt.outcome).toBe(result);
    expect(receipt.limit).toBe(result === "full" ? null : "available-stake");
  }
});

test("storage padding agrees with the pinned verifier and the V1 byte bounds", () => {
  for (const { originalSize, paddedLen, valid } of vectors.sizes) {
    const size = BigInt(originalSize);
    if (originalSize < 1024 || originalSize > 104857600) {
      expect(() => storagePaddedLength(size)).toThrow(RangeError);
    } else {
      expect(storagePaddedLength(size) === BigInt(paddedLen)).toBe(valid);
    }
  }
  expect(() => storagePaddedLength(1n << 64n)).toThrow(RangeError);
});

test("storage quotes keep collateral, replica blockers and liquid fees distinct", async () => {
  const join = `ok({height: 10, ledger-index: 2, expires-at: 298, base: ${decimal("10")}, retained: true, admission-floor: ${decimal("283")}, ongoing-floor: ${decimal("249")}, available-stake: ${decimal("260")}, allowed: false, would-activate: true})`;
  const responses = {
    "quote-join": join,
    "quote-leave": "",
    "get-host-portfolio": `{reserved-base: ${decimal("11")}, active-files: 1, memberships: 2, storage-collateral-required: ${decimal("311")}}`,
  };
  const { session } = setup(responses);
  const files = session.bind(Filestorage.Contract, "filestorage@0.0");
  const quote = await files.quoteJoin(7n, "file");
  expect(quote.allowed).toBe(false);
  expect(quote.admissionFloor.toString()).toBe("283");
  expect(quote.ongoingFloor.toString()).toBe("249");
  expect(await files.getHostPortfolio(7n)).toMatchObject({
    activeFiles: 1n,
    memberships: 2n,
  });
  for (const blocker of ["pending", "replication", "collateral", null]) {
    const burn = blocker ? "0" : "0.5625";
    responses["quote-leave"] =
      `ok({height: 10, eligible-before: 4, eligible-after: 3, retained: false, ongoing-floor: ${decimal("283")}, stake: ${decimal("260")}, burn: ${decimal(burn)}, blocked: ${blocker ? "some(" + blocker + ")" : "none"}})`;
    const exit = await files.quoteLeave(7n, "file");
    expect(exit.blocked).toBe(blocker);
    expect(exit.burn.toString()).toBe(burn);
  }
});

test("full withdrawal blockers, cancellation and exhaustion remain distinguishable", async () => {
  const request = "{kind: full, matures-at: 2128}";
  const responses = { "get-withdrawal-status": "" };
  const zero = decimal("0");
  const bond = decimal("260");
  const { session } = setup(responses);
  const stake = session.bind(Staking.Contract, "staking@0.0");
  for (const [state, blocker] of [
    ["unbonded", null],
    ["bonded", null],
    ["unbonding", null],
    ["blocked", "validation"],
    ["blocked", "active-service"],
    ["blocked", "inactive-membership"],
    ["blocked", "storage-hold"],
  ] as const) {
    const pending = state === "unbonding" || state === "blocked";
    const amount = state === "unbonded" ? zero : bond;
    responses["get-withdrawal-status"] =
      `ok({height: ${state === "unbonding" ? 2127 : 2128}, state: ${state}, bonded: ${amount}, required-to-remain: ${zero}, surplus: ${amount}, pending: ${pending ? "some(" + request + ")" : "none"}, remaining-blocks: ${state === "unbonding" ? 1 : 0}, estimated-payout: none, blocker: ${blocker ? "some(" + blocker + ")" : "none"}})`;
    const status = await stake.getWithdrawalStatus("7");
    expect(status.state).toBe(state);
    expect(status.blocker).toBe(blocker);
    expect(status.pending?.kind.kind).toBe(pending ? "full" : undefined);
  }
  const write = (func: string, value: string) =>
    setup({}, [
      { ...outcome(value), contract: "staking_0_0", func },
    ]).session.bind(Staking.Contract, "staking@0.0");
  const cancelled = await write(
    "cancel-unstake",
    `ok({matures-at: 2128, bonded: ${bond}})`,
  )
    .cancelUnstake()
    .withGasLimit(100000n);
  expect(cancelled.maturesAt).toBe(2128n);
  const slash = await write(
    "slash",
    `ok({node-id: 7, cleared: some(${request}), burned: ${bond}, remaining: ${zero}})`,
  )
    .slash(7n, Decimal.from("260"))
    .withGasLimit(100000n);
  expect(slash.nodeId).toBe(7n);
  expect(slash.cleared).toEqual({ kind: { kind: "full" }, maturesAt: 2128n });
});
