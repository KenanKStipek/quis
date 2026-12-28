// The hosted gate's transport verifies TLS whatever the environment says:
// `NODE_TLS_REJECT_UNAUTHORIZED=0` would otherwise let a man in the middle take the key.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, request, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { directFetch } from '../src/direct-fetch.js';

describe('directFetch and TLS', () => {
  let dir: string;
  let server: Server;
  let origin: string;

  beforeAll(async () => {
    // A throwaway self-signed certificate for 127.0.0.1 (the openssl command, as quis's TLS tests use).
    dir = mkdtempSync(join(tmpdir(), 'aam-tls-'));
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:prime256v1',
        '-nodes',
        '-keyout',
        join(dir, 'key.pem'),
        '-out',
        join(dir, 'cert.pem'),
        '-days',
        '1',
        '-subj',
        '/CN=127.0.0.1',
        '-addext',
        'subjectAltName=IP:127.0.0.1',
      ],
      { stdio: 'ignore' },
    );
    server = createServer(
      { key: readFileSync(join(dir, 'key.pem')), cert: readFileSync(join(dir, 'cert.pem')) },
      (_req, res) => res.end('{"ok":true}'),
    );
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    origin = `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(dir, { recursive: true, force: true });
  });

  it('refuses a self-signed server, also with NODE_TLS_REJECT_UNAUTHORIZED=0', async () => {
    const before = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    try {
      // The variable does what it says for a request of node's own…
      const plain = await new Promise<number>((resolve, reject) =>
        request(`${origin}/`, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        })
          .on('error', reject)
          .end(),
      );
      expect(plain).toBe(200);
      // …but not for the hosted gate's transport.
      await expect(
        directFetch()(`${origin}/v1/process`, { method: 'POST', body: '{}' }),
      ).rejects.toThrow(/self[- ]signed|certificate/i);
    } finally {
      if (before === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = before;
    }
  });
});

// A deadline that aborts the request after the headers must
// error the body, as the global fetch (undici) does, never end it cleanly: a clean end read as a
// short answer (`hosted.invalid`), so a gate that stalled after its headers was never a timeout.
describe('directFetch and an abort after the headers', () => {
  it('errors the body with an AbortError', async () => {
    const { createServer: createHttpServer } = await import('node:http');
    // A body delimited by the connection's close (no length, not chunked): the socket's end would
    // read as the body's.
    const stalling = createHttpServer((req, res) => {
      req.resume();
      req.on('end', () =>
        res.socket?.write(
          'HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n: keepalive\n\n',
        ),
      );
      // …and nothing more until the client goes.
    });
    await new Promise<void>((resolve) => stalling.listen(0, '127.0.0.1', resolve));
    const port = (stalling.address() as AddressInfo).port;
    try {
      const controller = new AbortController();
      const resp = await directFetch()(`http://127.0.0.1:${port}/v1/process/stream`, {
        method: 'POST',
        body: '{}',
        signal: controller.signal,
      });
      expect(resp.status).toBe(200);
      const reader = resp.body!.getReader();
      await reader.read(); // the keepalive comment
      setTimeout(() => controller.abort(), 50);
      await expect(reader.read()).rejects.toMatchObject({ name: 'AbortError' });
    } finally {
      stalling.closeAllConnections();
      await new Promise<void>((resolve) => stalling.close(() => resolve()));
    }
  });
});
