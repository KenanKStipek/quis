// Types for wasm-stamp.mjs (plain ESM, shared with scripts/build-wasm.sh), for the tests.
export const packageRoot: string;
export const repoRoot: string;
export const wasmDir: string;
export const wasmPath: string;
export const stampPath: string;
export const REBUILD: string;
export const TARGET_STUBS: readonly string[];
export function manifestForStamp(text: string): string;
export function isInput(name: string): boolean;
export function inputFiles(): string[];
export function inputsHash(): string;
export function wasmHash(): string;
export function readStamp(): {
  inputs: string;
  wasm: string;
  toolchain: string;
  image: string;
  platform: string;
};
export function lockPackages(path: string): Map<string, string[]>;
export function lockDisagreements(): string[];
