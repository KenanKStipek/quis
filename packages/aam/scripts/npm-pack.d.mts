// Types for npm-pack.mjs (plain ESM, run by the release workflow), for the tests.
export interface NpmPackage {
  name: string;
  dir: string;
}
export const PACKAGES: readonly NpmPackage[];
export function readTarball(gz: Buffer): Map<string, Buffer>;
export function neverPublished(path: string): boolean;
export function checkPackage(files: Map<string, Buffer>, options: { version: string }): string[];
