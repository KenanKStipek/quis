// Procedural placeholder icons (gilt ring on void) so the extension has valid PNGs without
// binary assets in git. Final art replaces them later. The image data is a zlib stream of stored
// (uncompressed) deflate blocks, written here rather than by Node's zlib, whose output depends on
// the zlib build Node links: the icons, and so the store zips, are the same bytes on any Node.

function crc32(buf) {
  let c,
    crc = ~0;
  for (let i = 0; i < buf.length; i++) {
    c = (crc ^ buf[i]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return ~crc >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

function adler32(buf) {
  let a = 1,
    b = 0;
  for (const byte of buf) {
    a = (a + byte) % 65521;
    b = (b + a) % 65521;
  }
  return ((b << 16) | a) >>> 0;
}

/** A zlib stream (RFC 1950) of stored deflate blocks (RFC 1951 §3.2.4): no compression, no zlib. */
export function zlibStored(data) {
  const parts = [Buffer.from([0x78, 0x01])];
  for (let at = 0; at === 0 || at < data.length; at += 0xffff) {
    const block = data.subarray(at, at + 0xffff);
    const head = Buffer.alloc(5);
    head[0] = at + 0xffff >= data.length ? 1 : 0; // BFINAL on the last block; BTYPE 00, stored
    head.writeUInt16LE(block.length, 1);
    head.writeUInt16LE(~block.length & 0xffff, 3);
    parts.push(head, block);
  }
  const check = Buffer.alloc(4);
  check.writeUInt32BE(adler32(data));
  parts.push(check);
  return Buffer.concat(parts);
}

const mix = (a, b, t) => a.map((v, i) => Math.round(v + (b[i] - v) * t));

export function icon(size) {
  const void_ = [7, 8, 11],
    bronze = [138, 90, 43],
    gold = [217, 173, 85],
    gilt = [243, 213, 142];
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const c = (size - 1) / 2;
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    for (let x = 0; x < size; x++) {
      const d = Math.hypot(x - c, y - c) / (size / 2);
      let rgb = void_,
        a = 255;
      if (d > 1) a = 0;
      else if (d > 0.72) {
        const t = (x + y) / (2 * size); // diagonal gilt sweep
        rgb = t < 0.5 ? mix(bronze, gilt, t * 2) : mix(gilt, bronze, (t - 0.5) * 2);
      } else if (d > 0.62) rgb = bronze;
      else if (d < 0.28) rgb = mix(gold, gilt, 1 - d / 0.28);
      const o = y * (size * 4 + 1) + 1 + x * 4;
      raw[o] = rgb[0];
      raw[o + 1] = rgb[1];
      raw[o + 2] = rgb[2];
      raw[o + 3] = a;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlibStored(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}
