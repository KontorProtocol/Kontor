/** @module Interface root:component/numerics **/
export function u64ToInteger(i: bigint): Integer;
export function s64ToInteger(i: bigint): Integer;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function stringToInteger(s: string): Integer;
export function integerToString(i: Integer): string;
export function eqInteger(a: Integer, b: Integer): boolean;
export function cmpInteger(a: Integer, b: Integer): Ordering;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function addInteger(a: Integer, b: Integer): Integer;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function subInteger(a: Integer, b: Integer): Integer;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function mulInteger(a: Integer, b: Integer): Integer;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function divInteger(a: Integer, b: Integer): Integer;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function mulAddDivRemInteger(a: Integer, b: Integer, carry: Integer, divisor: Integer): [Integer, Integer];
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function sqrtInteger(i: Integer): Integer;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function integerToDecimal(i: Integer): Decimal;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function decimalToInteger(d: Decimal): Integer;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function u64ToDecimal(i: bigint): Decimal;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function s64ToDecimal(i: bigint): Decimal;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function f64ToDecimal(f: number): Decimal;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function stringToDecimal(s: string): Decimal;
export function decimalToString(d: Decimal): string;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function eqDecimal(a: Decimal, b: Decimal): boolean;
export function cmpDecimal(a: Decimal, b: Decimal): Ordering;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function addDecimal(a: Decimal, b: Decimal): Decimal;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function subDecimal(a: Decimal, b: Decimal): Decimal;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function mulDecimal(a: Decimal, b: Decimal): Decimal;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function divDecimal(a: Decimal, b: Decimal): Decimal;
/**
 * @throws {Error & { payload: NumericsError }} The error of the result, as the `payload` of the thrown error.
 */
export function log10Decimal(a: Decimal): Decimal;
export type Sign = import('./kontor-built-in-numbers-types.js').Sign;
export type Ordering = import('./kontor-built-in-numbers-types.js').Ordering;
export type Integer = import('./kontor-built-in-numbers-types.js').Integer;
export type Decimal = import('./kontor-built-in-numbers-types.js').Decimal;
export type NumericsError = NumericsErrorMessage | NumericsErrorOverflow | NumericsErrorDivByZero | NumericsErrorSyntax | NumericsErrorValidation;
export interface NumericsErrorMessage {
  tag: 'message',
  val: string,
}
export interface NumericsErrorOverflow {
  tag: 'overflow',
  val: string,
}
export interface NumericsErrorDivByZero {
  tag: 'div-by-zero',
  val: string,
}
export interface NumericsErrorSyntax {
  tag: 'syntax',
  val: string,
}
export interface NumericsErrorValidation {
  tag: 'validation',
  val: string,
}
