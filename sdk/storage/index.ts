export * as Filestorage from "./generated/filestorage.js";
export * as Staking from "./generated/staking.js";
export * as Nft from "./generated/nft.js";

export const MIN_FILE_BYTES = 1024n;
export const MAX_FILE_BYTES = 100n * 1024n * 1024n;

/** Number of Merkle leaves, not bytes. Creation quotes also check metadata and root encoding. */
export function storagePaddedLength(originalSize: bigint): bigint {
  if (
    typeof originalSize !== "bigint" ||
    originalSize < MIN_FILE_BYTES ||
    originalSize > MAX_FILE_BYTES
  )
    throw new RangeError("Expected a file of 1024 to 104857600 bytes");
  const bytesPerCodeword = 31n * 231n;
  const words = (originalSize + bytesPerCodeword - 1n) / bytesPerCodeword;
  let leaves = 1n;
  while (leaves < words * 255n) leaves *= 2n;
  return leaves;
}
