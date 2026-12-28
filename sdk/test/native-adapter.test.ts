import { expect, test } from "vitest";
import { createNativeBackend } from "../../sdk-native/src/adapter.js";

const Sign = { Plus: 0, Minus: 1 } as const;
const Ordering = { Less: 0, Equal: 1, Greater: 2 } as const;
const NumericsError_Tags = {
  Message: "Message",
  Overflow: "Overflow",
  DivByZero: "DivByZero",
  Syntax: "Syntax",
  Validation: "Validation",
} as const;

class FakeError extends Error {
  constructor(
    readonly tag: string,
    message: string,
  ) {
    super(message);
  }
}

const u8 = (...bytes: number[]) => Uint8Array.from(bytes);
const num = <S>(r0: bigint, sign: S) => ({ r0, r1: 0n, r2: 0n, r3: 0n, sign });
const fail = (e: unknown) => () => {
  throw e;
};
const makeAdapter = (overrides: Record<string, unknown> = {}) =>
  createNativeBackend({
    Sign,
    Ordering,
    NumericsError_Tags,
    ...overrides,
  } as Parameters<typeof createNativeBackend>[0]);

const capture = (fn: () => unknown): unknown => {
  try {
    fn();
  } catch (e) {
    return e;
  }
  throw new Error("expected throw");
};

const expectPayload = (caught: unknown, expected: unknown) => {
  expect((caught as { payload: unknown }).payload).toEqual(expected);
  expect(Object.getOwnPropertyDescriptor(caught, "payload")?.enumerable).toBe(
    false,
  );
};

test("byte marshaling and derivation path convert buffers and slices", () => {
  const seen: ArrayBuffer[] = [];
  let seenPath: unknown;
  const backend = makeAdapter({
    blsSecretKeyGen: (ab: ArrayBuffer) => {
      seen.push(ab);
      return u8(9, 8).buffer;
    },
    blsAggregateSignatures: (sigs: ArrayBuffer[]) => {
      seen.push(...sigs);
      return u8(7).buffer;
    },
    blsSecretFromSeedEip2333: (seed: ArrayBuffer, path: number[]) => {
      seen.push(seed);
      seenPath = path;
      return u8(42).buffer;
    },
  });

  const owned = u8(1, 2, 3, 4);
  expect(backend.blsSecretKeyGen(owned)).toStrictEqual(u8(9, 8));
  expect(seen[0]).toBe(owned.buffer);

  const backing = u8(0, 10, 20, 30, 0);
  const slice = backing.subarray(1, 4);
  backend.blsSecretKeyGen(slice);
  expect(seen[1]).not.toBe(backing.buffer);
  expect(new Uint8Array(seen[1]!)).toStrictEqual(u8(10, 20, 30));

  expect(backend.blsAggregateSignatures([owned, slice])).toStrictEqual(u8(7));
  expect(seen[2]).toBe(owned.buffer);
  expect(new Uint8Array(seen[3]!)).toStrictEqual(u8(10, 20, 30));

  const path = new Uint32Array([12381, 0, 0, 1]);
  expect(backend.blsSecretFromSeedEip2333(slice, path)).toStrictEqual(u8(42));
  expect(new Uint8Array(seen[4]!)).toStrictEqual(u8(10, 20, 30));
  expect(Array.isArray(seenPath)).toBe(true);
  expect(seenPath).toEqual([12381, 0, 0, 1]);
});

test.skipIf(typeof SharedArrayBuffer === "undefined")(
  "shared byte buffers are copied before they cross the native boundary",
  () => {
    const backend = makeAdapter({
      blsSecretKeyGen: (ab: ArrayBuffer) => {
        expect(ab).toBeInstanceOf(ArrayBuffer);
        return ab;
      },
    });
    const shared = new Uint8Array(new SharedArrayBuffer(3));
    shared.set([4, 5, 6]);
    expect(backend.blsSecretKeyGen(shared)).toStrictEqual(u8(4, 5, 6));
  },
);

test("numerics converts signs, orderings, and division tuples", () => {
  let cmpArgs: unknown[] = [];
  let divArgs: unknown[] = [];
  const ords = [Ordering.Less, Ordering.Equal, Ordering.Greater];
  const backend = makeAdapter({
    cmpInteger: (a: unknown, b: unknown) => {
      cmpArgs = [a, b];
      return ords.shift()!;
    },
    mulAddDivRemInteger: (...args: unknown[]) => {
      divArgs = args;
      return { quotient: num(7n, Sign.Minus), remainder: num(4n, Sign.Plus) };
    },
  });

  const pos = num(2n, "plus" as const);
  const neg = num(3n, "minus" as const);
  expect([
    backend.numerics.cmpInteger(neg, pos),
    backend.numerics.cmpInteger(pos, pos),
    backend.numerics.cmpInteger(pos, neg),
  ]).toEqual(["less", "equal", "greater"]);
  expect(cmpArgs).toEqual([num(2n, Sign.Plus), num(3n, Sign.Minus)]);

  const [q, r] = backend.numerics.mulAddDivRemInteger(pos, neg, pos, neg);
  expect(divArgs.map((v) => (v as { sign: number }).sign)).toEqual([
    Sign.Plus,
    Sign.Minus,
    Sign.Plus,
    Sign.Minus,
  ]);
  expect([q, r]).toEqual([num(7n, "minus"), num(4n, "plus")]);
});

test("errors attach non-enumerable .payload for numerics, fns, Wit", () => {
  const cases = [
    [NumericsError_Tags.Message, "message"],
    [NumericsError_Tags.Overflow, "overflow"],
    [NumericsError_Tags.DivByZero, "div-by-zero"],
    [NumericsError_Tags.Syntax, "syntax"],
    [NumericsError_Tags.Validation, "validation"],
    ["UnknownTag", "message"],
  ] as const;
  for (const [tag, expected] of cases) {
    const err = new FakeError(tag, `err:${tag}`);
    const backend = makeAdapter({ stringToInteger: fail(err) });
    const caught = capture(() => backend.numerics.stringToInteger("x"));
    expect(caught).toBe(err);
    expectPayload(caught, { tag: expected, val: `err:${tag}` });
  }

  const fnErr = new FakeError("Message", "bad inst");
  const pretagged = new FakeError("Message", "outer");
  Object.defineProperty(pretagged, "payload", { value: "keep" });
  const witErr = new FakeError("Message", "wit boom");
  let seenText = "";
  class FakeWit {
    constructor(text: string) {
      seenText = text;
    }
    encodeCall(fn: string, args: string) {
      if (fn === "fail") throw witErr;
      return `${fn}(${args})`;
    }
    decodeResult = fail(witErr);
  }

  const backend = makeAdapter({
    Wit: FakeWit,
    serializeInst: fail(fnErr),
    deserializeInst: fail(pretagged),
    blsSign: fail("primitive"),
  });

  const caughtFn = capture(() => backend.serializeInst("{}"));
  expect(caughtFn).toBe(fnErr);
  expectPayload(caughtFn, "bad inst");
  expectPayload(
    capture(() => backend.deserializeInst(u8(1))),
    "keep",
  );
  expect(capture(() => backend.blsSign(u8(1), u8(2)))).toBe("primitive");

  const wit = new backend.witCodec.Wit("world root {}");
  expect(seenText).toBe("world root {}");
  expect(wit.encodeCall("ok", "1")).toBe("ok(1)");
  for (const call of [
    () => wit.encodeCall("fail", "{}"),
    () => wit.decodeResult("ok", "1"),
  ]) {
    const caught = capture(call);
    expect(caught).toBe(witErr);
    expectPayload(caught, "wit boom");
  }
});
