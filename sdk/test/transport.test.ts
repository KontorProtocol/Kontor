/**
 * Unit tests for `HttpTransport.view` — the read-only, account-free
 * transport operation. A mock `fetch` stands in for the indexer; these
 * pin the request shape and the Ok / Err / HTTP-error handling.
 */
import { test, expect } from "vitest";
import { HttpTransport } from "../src/transport/http.js";
import { ContractAddress } from "../src/canonical/ContractAddress.js";
import { ContractError, TransportError } from "../src/errors.js";
import { HolderRef } from "../src/canonical/HolderRef.js";
import { signet } from "../src/chains.js";
import type { Identity } from "../src/identity.js";

/** Throwaway account — `view` never signs, but the option is required. */
const stubIdentity: Identity = {
  xOnlyPubKey: "00".repeat(32),
  address: "tb1pstub",
  holderRef: HolderRef.xOnlyPubkey("00".repeat(32)),
};

function transportWith(fetchImpl: typeof fetch): HttpTransport {
  return new HttpTransport({
    chain: signet,
    identity: stubIdentity,
    url: "http://test/api",
    fetch: fetchImpl,
  });
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

const token = new ContractAddress("token", 0n, 0n);

test("HttpTransport.view: posts to /contracts/{addr} and returns the Ok value", async () => {
  let seen: { url: string; init: RequestInit } | undefined;
  const t = transportWith((async (url, init) => {
    seen = { url: url as string, init: init! };
    return jsonResponse({ result: { type: "Ok", value: "some(42)" } });
  }) as typeof fetch);

  const out = await t.view(token, "balance(core)");

  expect(out).toBe("some(42)");
  expect(seen!.url).toBe("http://test/api/contracts/token_0_0");
  expect(seen!.init.method).toBe("POST");
  expect(seen!.init.headers).toEqual({ "content-type": "application/json" });
  expect(JSON.parse(seen!.init.body as string)).toEqual({
    expr: "balance(core)",
  });
});

test("HttpTransport.view: throws ContractError on an Err result", async () => {
  const t = transportWith((async () =>
    jsonResponse({
      result: { type: "Err", message: "no such function" },
    })) as typeof fetch);

  await expect(t.view(token, "bogus()")).rejects.toBeInstanceOf(ContractError);
  await expect(t.view(token, "bogus()")).rejects.toThrow(/no such function/);
});

test("HttpTransport.view: throws TransportError on a non-2xx response", async () => {
  const t = transportWith((async () =>
    jsonResponse(
      { error: "Bad request: invalid address" },
      400,
    )) as typeof fetch);

  await expect(t.view(token, "balance(core)")).rejects.toBeInstanceOf(
    TransportError,
  );
  await expect(t.view(token, "balance(core)")).rejects.toThrow(/HTTP 400/);
});

test("HttpTransport.view: throws TransportError when the node is unreachable", async () => {
  const t = transportWith((() =>
    Promise.reject(new Error("ECONNREFUSED"))) as typeof fetch);

  await expect(t.view(token, "balance(core)")).rejects.toBeInstanceOf(
    TransportError,
  );
});

test("HttpTransport.view: throws TransportError on a non-JSON body", async () => {
  const t = transportWith(
    (async () =>
      new Response("<html>502 Bad Gateway</html>", {
        status: 200,
      })) as typeof fetch,
  );

  await expect(t.view(token, "balance(core)")).rejects.toThrow(/non-JSON/);
});

test("viewWithContext binds a quote to one read even across a same-height rollback", async () => {
  const contract = new ContractAddress("filestorage", 0n, 0n);
  const wave = 'quote-join(7, "f")';
  const context = {
    protocol_id: "11".repeat(32),
    execution_definition: "22".repeat(32),
    application_ordinal: "9007199254740993",
    lineage: "33".repeat(32),
    bitcoin_height: "120",
    bitcoin_hash: "44".repeat(32),
    checkpoint_height: "119",
    checkpoint_hash: "55".repeat(32),
    receipt_epoch: "3",
    rollback_generation: "2",
    simulation_height: null,
  };
  const replacement = {
    ...context,
    rollback_generation: "3",
    lineage: "66".repeat(32),
  };
  let calls = 0;
  const value = "ok({height: 120, allowed: true})";
  const t = transportWith(async () =>
    jsonResponse({
      result: {
        type: "Ok",
        value,
        context: [context, replacement][calls++],
      },
    }),
  );
  expect(await t.viewWithContext(contract, wave)).toEqual({ value, context });
  expect(await t.viewWithContext(contract, wave)).toEqual({
    value,
    context: replacement,
  });
  expect(calls).toBe(2);
  for (const invalid of [
    undefined,
    { ...context, checkpoint_hash: null },
    { ...context, application_ordinal: 2 },
    { ...context, simulation_height: "121" },
  ]) {
    const older = transportWith(async () =>
      jsonResponse({ result: { type: "Ok", value, context: invalid } }),
    );
    await expect(older.viewWithContext(contract, wave)).rejects.toBeInstanceOf(
      TransportError,
    );
    expect(await older.view(contract, wave)).toBe(value);
  }
});

test("HTTP reads send configured headers and only optional signer reads accept 404", async () => {
  const calls: [string, RequestInit | undefined][] = [];
  const t = new HttpTransport({
    chain: signet,
    identity: stubIdentity,
    url: "http://test/api/",
    headers: { Authorization: "Bearer test" },
    fetch: async (url, init) => {
      calls.push([String(url), init]);
      return new Response("missing", { status: 404 });
    },
  });

  expect(await t.signer("alice")).toBeNull();
  expect(await t.signerFootprint("alice")).toBeNull();
  await expect(t.provenance(token)).rejects.toThrow(
    /provenance returned HTTP 404/,
  );
  await expect(t.protocol()).rejects.toThrow(/protocol returned HTTP 404/);
  expect(calls.map(([url]) => url)).toEqual([
    "http://test/api/signers/alice",
    "http://test/api/signers/alice/footprint",
    "http://test/api/contracts/token_0_0/provenance",
    "http://test/api/protocol",
  ]);
  for (const [, init] of calls) {
    expect(init?.method).toBe("GET");
    expect(init?.headers).toEqual({ Authorization: "Bearer test" });
  }
});

test("HTTP reads preserve error details and wrap malformed responses", async () => {
  for (const read of [
    (t: HttpTransport) => t.signer("alice"),
    (t: HttpTransport) => t.signerFootprint("alice"),
    (t: HttpTransport) => t.contractProvenance(token),
  ]) {
    const denied = transportWith(async () =>
      jsonResponse({ error: "unauthorized" }, 403),
    );
    await expect(read(denied)).rejects.toThrow(/unauthorized/);
    const malformed = transportWith(async () => new Response("broken"));
    await expect(read(malformed)).rejects.toBeInstanceOf(TransportError);
  }
});
