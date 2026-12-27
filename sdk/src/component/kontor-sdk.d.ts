// world root:component/root
export interface ValidationError {
  message: string,
  location: string,
}
export type ValidationResult = ValidationResultOk | ValidationResultParseError | ValidationResultValidationErrors;
export interface ValidationResultOk {
  tag: 'ok',
}
export interface ValidationResultParseError {
  tag: 'parse-error',
  val: string,
}
export interface ValidationResultValidationErrors {
  tag: 'validation-errors',
  val: Array<ValidationError>,
}
export type * as KontorBuiltInNumbersTypes from './interfaces/kontor-built-in-numbers-types.js'; // import kontor:built-in/numbers-types
export * as witCodec from './interfaces/root-component-wit-codec.js'; // export root:component/wit-codec
export * as numerics from './interfaces/root-component-numerics.js'; // export root:component/numerics
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function serializeInst(jsonStr: string): Uint8Array;
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function deserializeInst(bytes: Uint8Array): string;
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function blsSecretKeyGen(ikm: Uint8Array): Uint8Array;
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function blsSecretFromSeedEip2333(seed: Uint8Array, path: Uint32Array): Uint8Array;
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function blsPubkeyFromSecret(secret: Uint8Array): Uint8Array;
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function blsSign(secret: Uint8Array, message: Uint8Array): Uint8Array;
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function blsVerify(pubkey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function aggregateSigningMessage(claimJson: string, nonce: bigint, sponsored: boolean, instJson: string): Uint8Array;
/**
* @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
*/
export function blsAggregateSignatures(signatures: Array<Uint8Array>): Uint8Array;
export function validateWit(witContent: string): ValidationResult;
/** Permanently stop this instance and dispose guest-owned host resources. */
export const _util: { stop(): void; whenIdle(): Promise<void>;  /** Test whether a value is a declared WIT result error from this instance. */
isComponentError(value: unknown): value is Error & { readonly payload: unknown }; };
export type Result<T, E> = { tag: 'ok', val: T } | { tag: 'err', val: E };
