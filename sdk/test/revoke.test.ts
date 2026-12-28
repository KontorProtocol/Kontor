import { afterEach, expect, test, vi } from "vitest";
import { waitForRevoke } from "./revoke.js";

const receipt = {
  txid: "revoke",
  input_index: 0,
  op_index: 0,
  contract: "token_0_0",
  func: "detach",
  status: "Ok",
  confirmed_height: 101,
};

afterEach(() => {
  vi.unstubAllGlobals();
});

test("revoke waits through missing and executed but unconfirmed results", async () => {
  const read = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ result: null }))
    .mockResolvedValueOnce(
      Response.json({ result: { ...receipt, confirmed_height: null } }),
    )
    .mockResolvedValueOnce(Response.json({ result: receipt }));
  vi.stubGlobal("fetch", read);
  await waitForRevoke("/api", receipt.txid);
  expect(read).toHaveBeenCalledTimes(3);
  expect(read.mock.calls[0]![0]).toBe("/api/results/revoke_0_0");
});

test.each([
  { status: "ContractErr" },
  { txid: "attach" },
  { func: "transfer" },
])("rejects a failed or unrelated revoke receipt %o", async (change) => {
  const read = vi
    .fn()
    .mockResolvedValue(Response.json({ result: { ...receipt, ...change } }));
  vi.stubGlobal("fetch", read);
  await expect(waitForRevoke("/api", receipt.txid)).rejects.toThrow(
    /Confirm revoke/,
  );
  expect(read).toHaveBeenCalledTimes(1);
});
