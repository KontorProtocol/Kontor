/** @module Interface root:component/wit-codec **/

export class Wit implements Disposable {
  constructor(text: string)
  /**
  * @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
  */
  encodeCall(fnName: string, argsJson: string): string;
  /**
  * @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
  */
  decodeResult(fnName: string, wave: string): string;
  /**
  * @throws {Error & { payload: string }} The error of the result, as the `payload` of the thrown error.
  */
  parse(): string;
  [Symbol.dispose](): void;
}
