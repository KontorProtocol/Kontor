import { expect, vi } from "vitest";
import type { ResultInfo, ResultResponse } from "../src/bindings.js";

export async function waitForRevoke(apiUrl: string, txid: string) {
  // The escrow input carries a single detach. Batch execution can produce
  // a receipt before Bitcoin confirmation, without a second execution event.
  const url = `${apiUrl}/results/${txid}_0_0`;
  const controller = new AbortController();
  try {
    await vi.waitUntil(
      async () => {
        const response = await fetch(url, { signal: controller.signal });
        if (!response.ok)
          throw new Error(`GET ${url} failed (${response.status})`);
        const { result }: ResultResponse<ResultInfo | null> =
          await response.json();
        if (result === null) return false;
        expect(result).toMatchObject({
          txid,
          input_index: 0,
          op_index: 0,
          contract: "token_0_0",
          func: "detach",
          status: "Ok",
        });
        return result.confirmed_height != null;
      },
      { interval: 200, timeout: 90_000, message: `Confirm revoke ${txid}` },
    );
  } finally {
    controller.abort();
  }
}
