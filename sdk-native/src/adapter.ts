/**
 * Side-effect-free adapter factory for `@kontor/sdk-native`.
 *
 * Re-shapes the uniffi-generated bindings (`./generated/kontor_sdk_native`)
 * into the `KontorBackend` surface expected by `@kontor/sdk`:
 *   1. bytes: native uses `ArrayBuffer`, the SDK contract uses `Uint8Array`.
 *   2. sign / ordering: native enums map to string unions.
 *   3. path: native `number[]` maps from the SDK's `Uint32Array`.
 *   4. errors: attach jco-shaped non-enumerable `.payload` before rethrowing.
 *
 * Uses only a type-only import of the generated module so it carries no
 * runtime React Native or `@ubjs/core` imports and can be unit-tested in Node.
 */
import type * as Native from "./generated/kontor_sdk_native";

type Sign = "plus" | "minus";
type Ordering = "less" | "equal" | "greater";
/** The jco-shaped numeric record held by the SDK's Integer/Decimal wrappers. */
type Num = { r0: bigint; r1: bigint; r2: bigint; r3: bigint; sign: Sign };

const toU8 = (ab: ArrayBuffer): Uint8Array => new Uint8Array(ab);

// Native bindings require an exact, standalone `ArrayBuffer`. Reuse a plain
// buffer owned in full; copy views into larger buffers or SharedArrayBuffers.
const toAB = (u8: Uint8Array): ArrayBuffer => {
  if (
    u8.byteOffset === 0 &&
    u8.byteLength === u8.buffer.byteLength &&
    u8.buffer instanceof ArrayBuffer
  ) {
    return u8.buffer;
  }
  const ab = new ArrayBuffer(u8.byteLength);
  new Uint8Array(ab).set(u8);
  return ab;
};

const rethrowWith = (e: unknown, payload: unknown): never => {
  if (e instanceof Error && !("payload" in e)) {
    Object.defineProperty(e, "payload", { value: payload });
  }
  throw e;
};

const withStringPayload =
  <A extends unknown[], R>(fn: (...args: A) => R) =>
  (...args: A): R => {
    try {
      return fn(...args);
    } catch (e) {
      return rethrowWith(e, e instanceof Error ? e.message : String(e));
    }
  };

export function createNativeBackend(gen: typeof Native) {
  const numericsTags: Record<string, string> = {
    [gen.NumericsError_Tags.Message]: "message",
    [gen.NumericsError_Tags.Overflow]: "overflow",
    [gen.NumericsError_Tags.DivByZero]: "div-by-zero",
    [gen.NumericsError_Tags.Syntax]: "syntax",
    [gen.NumericsError_Tags.Validation]: "validation",
  };

  const withNumericsPayload =
    <A extends unknown[], R>(fn: (...args: A) => R) =>
    (...args: A): R => {
      try {
        return fn(...args);
      } catch (e) {
        const err = e as { tag?: string; message?: string };
        return rethrowWith(e, {
          tag: (err.tag && numericsTags[err.tag]) || "message",
          val: String(err.message ?? e),
        });
      }
    };

  const signToNative = (s: Sign): Native.Sign =>
    s === "plus" ? gen.Sign.Plus : gen.Sign.Minus;
  const signToStr = (s: Native.Sign): Sign =>
    s === gen.Sign.Plus ? "plus" : "minus";
  const ordToStr = (o: Native.Ordering): Ordering =>
    o === gen.Ordering.Less
      ? "less"
      : o === gen.Ordering.Equal
        ? "equal"
        : "greater";

  // Native.Integer and Native.Decimal share the same `{r0..r3, sign}` shape.
  const toNativeNum = (r: Num): Native.Integer => ({
    r0: r.r0,
    r1: r.r1,
    r2: r.r2,
    r3: r.r3,
    sign: signToNative(r.sign),
  });
  const fromNativeNum = (r: Native.Integer): Num => ({
    r0: r.r0,
    r1: r.r1,
    r2: r.r2,
    r3: r.r3,
    sign: signToStr(r.sign),
  });

  const rawNumerics = {
    u64ToInteger: (i: bigint): Num => fromNativeNum(gen.u64ToInteger(i)),
    s64ToInteger: (i: bigint): Num => fromNativeNum(gen.s64ToInteger(i)),
    stringToInteger: (s: string): Num => fromNativeNum(gen.stringToInteger(s)),
    integerToString: (i: Num): string => gen.integerToString(toNativeNum(i)),
    eqInteger: (a: Num, b: Num): boolean =>
      gen.eqInteger(toNativeNum(a), toNativeNum(b)),
    cmpInteger: (a: Num, b: Num): Ordering =>
      ordToStr(gen.cmpInteger(toNativeNum(a), toNativeNum(b))),
    addInteger: (a: Num, b: Num): Num =>
      fromNativeNum(gen.addInteger(toNativeNum(a), toNativeNum(b))),
    subInteger: (a: Num, b: Num): Num =>
      fromNativeNum(gen.subInteger(toNativeNum(a), toNativeNum(b))),
    mulInteger: (a: Num, b: Num): Num =>
      fromNativeNum(gen.mulInteger(toNativeNum(a), toNativeNum(b))),
    divInteger: (a: Num, b: Num): Num =>
      fromNativeNum(gen.divInteger(toNativeNum(a), toNativeNum(b))),
    mulAddDivRemInteger: (
      a: Num,
      b: Num,
      carry: Num,
      divisor: Num,
    ): [Num, Num] => {
      const result = gen.mulAddDivRemInteger(
        toNativeNum(a),
        toNativeNum(b),
        toNativeNum(carry),
        toNativeNum(divisor),
      );
      return [fromNativeNum(result.quotient), fromNativeNum(result.remainder)];
    },
    sqrtInteger: (i: Num): Num =>
      fromNativeNum(gen.sqrtInteger(toNativeNum(i))),
    integerToDecimal: (i: Num): Num =>
      fromNativeNum(gen.integerToDecimal(toNativeNum(i))),
    decimalToInteger: (d: Num): Num =>
      fromNativeNum(gen.decimalToInteger(toNativeNum(d))),
    u64ToDecimal: (i: bigint): Num => fromNativeNum(gen.u64ToDecimal(i)),
    s64ToDecimal: (i: bigint): Num => fromNativeNum(gen.s64ToDecimal(i)),
    f64ToDecimal: (f: number): Num => fromNativeNum(gen.f64ToDecimal(f)),
    stringToDecimal: (s: string): Num => fromNativeNum(gen.stringToDecimal(s)),
    decimalToString: (d: Num): string => gen.decimalToString(toNativeNum(d)),
    eqDecimal: (a: Num, b: Num): boolean =>
      gen.eqDecimal(toNativeNum(a), toNativeNum(b)),
    cmpDecimal: (a: Num, b: Num): Ordering =>
      ordToStr(gen.cmpDecimal(toNativeNum(a), toNativeNum(b))),
    addDecimal: (a: Num, b: Num): Num =>
      fromNativeNum(gen.addDecimal(toNativeNum(a), toNativeNum(b))),
    subDecimal: (a: Num, b: Num): Num =>
      fromNativeNum(gen.subDecimal(toNativeNum(a), toNativeNum(b))),
    mulDecimal: (a: Num, b: Num): Num =>
      fromNativeNum(gen.mulDecimal(toNativeNum(a), toNativeNum(b))),
    divDecimal: (a: Num, b: Num): Num =>
      fromNativeNum(gen.divDecimal(toNativeNum(a), toNativeNum(b))),
    log10Decimal: (a: Num): Num =>
      fromNativeNum(gen.log10Decimal(toNativeNum(a))),
  };

  const numerics: typeof rawNumerics = Object.fromEntries(
    Object.entries(rawNumerics).map(([name, fn]) => [
      name,
      withNumericsPayload(fn as (...args: unknown[]) => unknown),
    ]),
  ) as typeof rawNumerics;

  // Composition keeps the uniffi object's pointer lifecycle inside the
  // generated class while attaching the web backend's `.payload` on errors.
  class Wit {
    private readonly inner: Native.Wit;

    constructor(text: string) {
      this.inner = new gen.Wit(text);
    }

    encodeCall(fnName: string, argsJson: string): string {
      try {
        return this.inner.encodeCall(fnName, argsJson);
      } catch (e) {
        return rethrowWith(e, e instanceof Error ? e.message : String(e));
      }
    }

    decodeResult(fnName: string, wave: string): string {
      try {
        return this.inner.decodeResult(fnName, wave);
      } catch (e) {
        return rethrowWith(e, e instanceof Error ? e.message : String(e));
      }
    }
  }

  // Inferred declarations cannot expose a factory-local class's private field.
  const witCodec: {
    Wit: new (text: string) => Pick<Native.Wit, "encodeCall" | "decodeResult">;
  } = { Wit };

  return {
    numerics,
    witCodec,
    serializeInst: withStringPayload(
      (jsonStr: string): Uint8Array => toU8(gen.serializeInst(jsonStr)),
    ),
    deserializeInst: withStringPayload((bytes: Uint8Array): string =>
      gen.deserializeInst(toAB(bytes)),
    ),
    blsSecretKeyGen: withStringPayload(
      (ikm: Uint8Array): Uint8Array => toU8(gen.blsSecretKeyGen(toAB(ikm))),
    ),
    blsSecretFromSeedEip2333: withStringPayload(
      (seed: Uint8Array, path: Uint32Array): Uint8Array =>
        toU8(gen.blsSecretFromSeedEip2333(toAB(seed), Array.from(path))),
    ),
    blsPubkeyFromSecret: withStringPayload(
      (secret: Uint8Array): Uint8Array =>
        toU8(gen.blsPubkeyFromSecret(toAB(secret))),
    ),
    blsSign: withStringPayload(
      (secret: Uint8Array, message: Uint8Array): Uint8Array =>
        toU8(gen.blsSign(toAB(secret), toAB(message))),
    ),
    blsVerify: withStringPayload(
      (
        pubkey: Uint8Array,
        message: Uint8Array,
        signature: Uint8Array,
      ): boolean =>
        gen.blsVerify(toAB(pubkey), toAB(message), toAB(signature)),
    ),
    aggregateSigningMessage: withStringPayload(
      (
        claimJson: string,
        nonce: bigint,
        sponsored: boolean,
        instJson: string,
      ): Uint8Array =>
        toU8(
          gen.aggregateSigningMessage(claimJson, nonce, sponsored, instJson),
        ),
    ),
    blsAggregateSignatures: withStringPayload(
      (signatures: Array<Uint8Array>): Uint8Array =>
        toU8(gen.blsAggregateSignatures(signatures.map(toAB))),
    ),
  };
}
