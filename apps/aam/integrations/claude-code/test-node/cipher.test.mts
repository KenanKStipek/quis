// The vendored ChaCha20-Poly1305 the mod seals with (hooks/vendor/noble-ciphers),
// checked against RFC 8439's AEAD vectors and, on random inputs, against
// Node's own (OpenSSL's) chacha20-poly1305. quis's side (ring) is checked
// against the same §2.8.2 vector in quis/src/sealed.rs, and both meet end to
// end in mod.test.mts's real-sidecar scenarios.

import crypto from 'node:crypto';

import { describe, expect, test } from 'vitest';

import { chacha20poly1305 } from '../hooks/vendor/noble-ciphers/chacha.js';

const h = (text: string) => new Uint8Array(Buffer.from(text.replace(/[^0-9a-f]/g, ''), 'hex'));

function native(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, plain: Uint8Array) {
  const c = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  c.setAAD(ad, { plaintextLength: plain.length });
  return new Uint8Array(Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]));
}

function nativeOpen(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, sealed: Uint8Array) {
  const d = crypto.createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  d.setAAD(ad, { plaintextLength: sealed.length - 16 });
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  return new Uint8Array(
    Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]),
  );
}

const VECTORS = [
  {
    name: 'RFC 8439 §2.8.2',
    key: '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f',
    nonce: '070000004041424344454647',
    ad: '50515253c0c1c2c3c4c5c6c7',
    plain: Buffer.from(
      "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
    ),
    sealed:
      'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b' +
      '1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
      '3ff4def08e4b7a9de576d26586cec64b6116' +
      '1ae10b594f09e26a7e902ecbd0600691',
  },
  {
    name: 'RFC 8439 Appendix A.5',
    key: '1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0',
    nonce: '000000000102030405060708',
    ad: 'f33388860000000000004e91',
    plain: Buffer.from(
      'Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference material or to cite them other than as /\u201cwork in progress./\u201d',
    ),
    sealed:
      '64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0' +
      'bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855' +
      '9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e9' +
      '9040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a' +
      '0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130' +
      '305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b' +
      'eead9d67890cbb22392336fea1851f38',
  },
];

describe('RFC 8439 vectors', () => {
  for (const v of VECTORS) {
    test(v.name, () => {
      const aead = () => chacha20poly1305(h(v.key), h(v.nonce), h(v.ad));
      expect(Buffer.from(aead().encrypt(new Uint8Array(v.plain))).toString('hex')).toBe(v.sealed);
      expect(Buffer.from(aead().decrypt(h(v.sealed)))).toEqual(v.plain);
      // Node's own agrees, so the vectors are read right.
      expect(Buffer.from(nativeOpen(h(v.key), h(v.nonce), h(v.ad), h(v.sealed)))).toEqual(v.plain);
    });
  }
});

describe('against Node’s chacha20-poly1305 on random inputs', () => {
  const lengths = [
    0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1023, 1024, 1025, 65535,
    65536, 65537,
  ];
  test('10,000 random keys, nonces, associated data and texts, both ways', () => {
    for (let i = 0; i < 10_000; i += 1) {
      const key = crypto.randomBytes(32);
      const nonce = crypto.randomBytes(12);
      const ad = crypto.randomBytes(i % 7 === 0 ? 0 : (i * 13) % 97);
      const length = i < lengths.length ? lengths[i] : (i * 7919) % 300;
      const plain = crypto.randomBytes(length);
      const ours = chacha20poly1305(key, nonce, ad).encrypt(plain);
      expect(Buffer.from(ours).equals(Buffer.from(native(key, nonce, ad, plain)))).toBe(true);
      expect(Buffer.from(chacha20poly1305(key, nonce, ad).decrypt(ours)).equals(plain)).toBe(true);
    }
  });
});

describe('tampering is refused', () => {
  const key = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const ad = Buffer.from('quis-sidecar/2 request');
  const plain = Buffer.from('{"v":2,"id":1,"op":"judge_user","text":"hello"}');
  const sealed = chacha20poly1305(key, nonce, ad).encrypt(plain);
  test('a flipped bit in the ciphertext or the tag', () => {
    for (let i = 0; i < sealed.length; i += 1) {
      const bad = sealed.slice();
      bad[i] ^= 1 << (i % 8);
      expect(() => chacha20poly1305(key, nonce, ad).decrypt(bad)).toThrow();
    }
  });
  test('another nonce, associated data or key; a cut box', () => {
    const otherNonce = Buffer.from(nonce);
    otherNonce[11] ^= 1;
    expect(() => chacha20poly1305(key, otherNonce, ad).decrypt(sealed)).toThrow();
    expect(() =>
      chacha20poly1305(key, nonce, Buffer.from('quis-sidecar/2 response 1')).decrypt(sealed),
    ).toThrow();
    expect(() => chacha20poly1305(crypto.randomBytes(32), nonce, ad).decrypt(sealed)).toThrow();
    expect(() => chacha20poly1305(key, nonce, ad).decrypt(sealed.subarray(0, 15))).toThrow();
  });
});
