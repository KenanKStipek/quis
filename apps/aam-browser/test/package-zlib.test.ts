// The store zips and the icons in them never touch zlib: Node links whichever zlib it was built
// with (Homebrew's Node the system's, the official builds their own), and deflate output differs
// between them. With every zlib compressor made to throw, the zip and the icons are
// still written, and their bytes are the golden ones below on any Node.

import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';

vi.mock('node:zlib', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:zlib')>();
  const refuse = () => {
    throw new Error('zlib compression must not be used: its bytes depend on the zlib build');
  };
  return {
    ...real,
    deflateSync: refuse,
    deflateRawSync: refuse,
    gzipSync: refuse,
    brotliCompressSync: refuse,
    default: {
      ...real,
      deflateSync: refuse,
      deflateRawSync: refuse,
      gzipSync: refuse,
      brotliCompressSync: refuse,
    },
  };
});

const { zip } = await import('../scripts/package.mjs');
const { icon } = await import('../scripts/icons.mjs');

const sha256 = (b: Buffer) => createHash('sha256').update(b).digest('hex');

describe('without zlib', () => {
  it('writes the zip, every entry stored (method 0), with golden bytes', () => {
    const files = new Map([
      ['b/two.txt', Buffer.from('two\n'.repeat(100))],
      ['a.txt', Buffer.from('one\n')],
      ['empty', Buffer.alloc(0)],
    ]);
    const bytes = zip(files);
    for (let at = 0; bytes.readUInt32LE(at) === 0x04034b50;) {
      expect(bytes.readUInt16LE(at + 8), `method at ${at}`).toBe(0);
      expect(bytes.readUInt16LE(at + 4), `version needed at ${at}`).toBe(10);
      const size = bytes.readUInt32LE(at + 18);
      expect(size).toBe(bytes.readUInt32LE(at + 22)); // stored: compressed size = size
      at += 30 + bytes.readUInt16LE(at + 26) + size;
    }
    expect(sha256(bytes)).toBe(GOLDEN.zip);
  });

  it('writes the four icons, with golden bytes', () => {
    for (const size of [16, 32, 48, 128] as const)
      expect(sha256(icon(size)), `${size}.png`).toBe(GOLDEN.icons[size]);
  });
});

// The same under Node 20, 22, 24 (official builds, zlib 1.3.1) and 26 (Homebrew, system zlib 1.2.12).
const GOLDEN = {
  zip: 'c8583e9979f24ebc5ffd40a0c77582ad03d704b3e654604285c294f38572dc33',
  icons: {
    16: '503bd6d1416e054bc6e16794f7c644a28be335a4a70d8957dbb3a1bbc6021427',
    32: 'b1b7e9a988799a2b9604f49c3403efdbd75ca306feb2a1db853dae94d7224e0d',
    48: 'bc407543e2b17dcccc156c15ec8f4344a9aadd2cbe112f67d13d09647ccc762e',
    128: '1c6f636c297f4ccdc2852d226fb311675bd47af5c86eab625c8cb2def2730329',
  },
};
