// scripts/icons.mjs: the placeholder icons are valid PNGs whose image data is a zlib stream of
// stored (uncompressed) deflate blocks, written without zlib, so their bytes are the same on any
// Node.

import { inflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';

import { icon } from '../scripts/icons.mjs';

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (data: Buffer) => {
  let c = 0xffffffff;
  for (const b of data) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};

/** The PNG's chunks, each CRC checked. */
function chunks(png: Buffer): Array<{ type: string; data: Buffer }> {
  expect(png.subarray(0, 8)).toEqual(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  const out: Array<{ type: string; data: Buffer }> = [];
  for (let at = 8; at < png.length;) {
    const length = png.readUInt32BE(at);
    const typeAndData = png.subarray(at + 4, at + 8 + length);
    expect(png.readUInt32BE(at + 8 + length)).toBe(crc32(typeAndData));
    out.push({
      type: typeAndData.subarray(0, 4).toString('latin1'),
      data: typeAndData.subarray(4),
    });
    at += 12 + length;
  }
  return out;
}

describe('icon', () => {
  it.each([16, 32, 48, 128])('%i px: a valid RGBA PNG of that size', (size) => {
    const parts = chunks(icon(size));
    expect(parts.map((c) => c.type)).toEqual(['IHDR', 'IDAT', 'IEND']);
    const ihdr = parts[0].data;
    expect([ihdr.readUInt32BE(0), ihdr.readUInt32BE(4), ihdr[8], ihdr[9]]).toEqual([
      size,
      size,
      8,
      6,
    ]);
    const raw = inflateSync(parts[1].data); // zlib checks the Adler-32 too
    expect(raw.length).toBe((size * 4 + 1) * size);
    for (let y = 0; y < size; y++) expect(raw[y * (size * 4 + 1)], `row ${y} filter`).toBe(0);
    // The centre is gold, the corners transparent.
    const px = (x: number, y: number) =>
      raw.subarray(y * (size * 4 + 1) + 1 + x * 4).subarray(0, 4);
    expect(px(0, 0)[3]).toBe(0);
    expect(px(size >> 1, size >> 1)[3]).toBe(255);
  });

  it('stores its image data: a zlib stream of uncompressed deflate blocks', () => {
    const idat = chunks(icon(128))[1].data;
    expect([idat[0], idat[1]]).toEqual([0x78, 0x01]);
    // Each block: a header byte (BFINAL only on the last, BTYPE 00), LEN, ~LEN, then LEN bytes.
    let at = 2;
    let last = 0;
    while (!last) {
      last = idat[at] & 1;
      expect(idat[at] & 0b110, `block at ${at}`).toBe(0);
      const len = idat.readUInt16LE(at + 1);
      expect(idat.readUInt16LE(at + 3)).toBe(~len & 0xffff);
      at += 5 + len;
    }
    expect(at + 4).toBe(idat.length); // then the Adler-32
  });
});
