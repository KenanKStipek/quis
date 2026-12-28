// The extension as two zips: one for Chrome, one for Firefox.
//
//   node scripts/package.mjs [--out <dir>]        (default dist/release)
//   pnpm --filter @archangel/aam-browser package
//
// Builds the extension twice (scripts/build.mjs, each time into a new temporary folder), refuses
// unless both builds hold exactly FILES and are byte for byte the same, and writes
// archangel-michael-chrome-<version>.zip and archangel-michael-firefox-<version>.zip, printing each
// one's size and SHA-256. The zips are reproducible: entries sorted by path, every timestamp
// 1980-01-01 00:00, plain file modes, no directory entries, no extra fields, and every entry stored
// (method 0, uncompressed). Nothing goes through Node's zlib, whose deflate output depends on the
// zlib build Node links (Homebrew's Node uses the system's, the official builds their own): the same
// commit and lockfile give the same bytes on any Node, machine and working directory, which is how
// anybody can check the bundled code against its sources (README, "The zips").
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateRawSync } from 'node:zlib';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Every file a store build carries, in both browsers. */
export const FILES = [
  'NOTICE',
  'THIRD_PARTY_NOTICES',
  'aam_engine.wasm',
  'background.js',
  'content.js',
  'icons/128.png',
  'icons/16.png',
  'icons/32.png',
  'icons/48.png',
  'manifest.json',
  'popup.css',
  'popup.html',
  'popup.js',
];

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(data) {
  let c = 0xffffffff;
  for (const b of data) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const DOS_DATE = ((1980 - 1980) << 9) | (1 << 5) | 1; // 1980-01-01
const DOS_TIME = 0; // 00:00:00
const MODE = 0o100644; // a regular file, rw-r--r--

function checkPath(path) {
  if (
    !path ||
    path.startsWith('/') ||
    path.includes('\\') ||
    path.split('/').some((p) => p === '' || p === '.' || p === '..') ||
    !/^[\x21-\x7e]+$/.test(path)
  ) {
    throw new Error(`zip: refusing the path ${JSON.stringify(path)}`);
  }
}

/**
 * A reproducible zip of `files` (path → bytes): sorted, fixed times and modes, every entry stored,
 * nothing else.
 */
export function zip(files) {
  const entries = [...files.keys()].sort();
  const locals = [];
  const central = [];
  let offset = 0;
  for (const path of entries) {
    checkPath(path);
    const data = files.get(path);
    const name = Buffer.from(path, 'utf8');
    const body = data;
    const method = 0; // stored
    const version = 10; // 1.0: enough to extract a stored entry
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(version, 4);
    local.writeUInt16LE(0, 6); // flags
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28); // extra
    locals.push(local, name, body);

    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE((3 << 8) | 20, 4); // made by: Unix, zip 2.0 (the mode below is a Unix mode)
    entry.writeUInt16LE(version, 6);
    entry.writeUInt16LE(0, 8);
    entry.writeUInt16LE(method, 10);
    entry.writeUInt16LE(DOS_TIME, 12);
    entry.writeUInt16LE(DOS_DATE, 14);
    entry.writeUInt32LE(crc, 16);
    entry.writeUInt32LE(body.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(name.length, 28);
    // extra, comment, disk, internal attributes: 0
    entry.writeUInt32LE((MODE << 16) >>> 0, 38);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, name);
    offset += local.length + name.length + body.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, directory, end]);
}

/** The files in a zip `zip()` wrote (no comment, no zip64), by path. */
export function readZip(data) {
  const end = data.length - 22;
  if (end < 0 || data.readUInt32LE(end) !== 0x06054b50) throw new Error('readZip: not a zip');
  const count = data.readUInt16LE(end + 10);
  let at = data.readUInt32LE(end + 16);
  const files = new Map();
  for (let i = 0; i < count; i++) {
    if (data.readUInt32LE(at) !== 0x02014b50) throw new Error('readZip: bad central directory');
    const method = data.readUInt16LE(at + 10);
    const size = data.readUInt32LE(at + 20);
    const nameLength = data.readUInt16LE(at + 28);
    const skip = nameLength + data.readUInt16LE(at + 30) + data.readUInt16LE(at + 32);
    const local = data.readUInt32LE(at + 42);
    const name = data.subarray(at + 46, at + 46 + nameLength).toString('utf8');
    const start = local + 30 + data.readUInt16LE(local + 26) + data.readUInt16LE(local + 28);
    const body = data.subarray(start, start + size);
    files.set(name, method === 8 ? inflateRawSync(body) : Buffer.from(body));
    at += 46 + skip;
  }
  return files;
}

function walk(dir, base = dir, out = new Map()) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path, base, out);
    else out.set(relative(base, path).split(sep).join('/'), readFileSync(path));
  }
  return out;
}

const sha256 = (data) => createHash('sha256').update(data).digest('hex');

function build() {
  const out = mkdtempSync(join(tmpdir(), 'aam-browser-store-'));
  try {
    execFileSync(process.execPath, [join(root, 'scripts/build.mjs'), '--out', out], {
      cwd: root,
      stdio: ['ignore', 'ignore', 'inherit'],
    });
    return Object.fromEntries(['chrome', 'firefox'].map((t) => [t, zip(walk(join(out, t)))]));
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}

function main() {
  const at = process.argv.indexOf('--out');
  const out = at === -1 ? join(root, 'dist/release') : resolve(process.argv[at + 1]);
  const version = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version;
  const [first, second] = [build(), build()];
  mkdirSync(out, { recursive: true });
  for (const target of ['chrome', 'firefox']) {
    const files = [...readZip(first[target]).keys()];
    const extra = files.filter((f) => !FILES.includes(f));
    const missing = FILES.filter((f) => !files.includes(f));
    if (extra.length || missing.length) {
      console.error(
        `package: ${target}: unexpected files ${extra.join(', ') || '-'}; missing ${missing.join(', ') || '-'}`,
      );
      process.exit(1);
    }
    if (!first[target].equals(second[target])) {
      console.error(`package: ${target}: two builds differ; the zip is not reproducible`);
      process.exit(1);
    }
    const name = `archangel-michael-${target}-${version}.zip`;
    writeFileSync(join(out, name), first[target]);
    console.log(
      `${name}: ${files.length} files, ${first[target].length.toLocaleString('en-US')} bytes, sha256 ${sha256(first[target])} (built twice, identical)`,
    );
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
