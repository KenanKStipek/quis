// Types for package.mjs (plain ESM, run by the release workflow), for the tests.
export const FILES: readonly string[];
export function zip(files: Map<string, Buffer>): Buffer;
export function readZip(data: Buffer): Map<string, Buffer>;
