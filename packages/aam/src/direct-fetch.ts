// The hosted gate's transport over `node:http`/`node:https` (`@archangelmichael/aam/node` only, through
// hosted-http.ts): agents of its own, so no ambient proxy — `NODE_USE_ENV_PROXY` with
// `HTTP(S)_PROXY` sets the global agents and fetch's dispatcher, never these — no redirects, and
// TLS always verified.

import { Agent as HttpAgent, request as httpRequest, type IncomingMessage } from 'node:http';
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { Readable } from 'node:stream';

const NULL_BODY = new Set([101, 204, 205, 304]);

/**
 * `fetch` over `node:http`/`node:https` with agents of its own: no ambient proxy (whatever
 * `NODE_USE_ENV_PROXY` says), no redirects (an http request never follows one), aborted by the
 * signal. Enough of `fetch` for this client: a string body, the status, headers and a streamed body.
 */
export function directFetch(): typeof fetch {
  const agents = {
    http: new HttpAgent({ keepAlive: true }),
    // Explicit, so `NODE_TLS_REJECT_UNAUTHORIZED=0` never turns verification off for the gate.
    https: new HttpsAgent({ keepAlive: true, rejectUnauthorized: true }),
  };
  return (input: string | URL | Request, init: RequestInit = {}) =>
    new Promise<Response>((resolve, reject) => {
      const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
      const tls = url.protocol === 'https:';
      const body = typeof init.body === 'string' ? init.body : undefined;
      const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
      if (body !== undefined) headers['content-length'] = String(Buffer.byteLength(body));
      const req = (tls ? httpsRequest : httpRequest)(
        url,
        {
          method: init.method ?? 'GET',
          headers,
          agent: tls ? agents.https : agents.http,
          signal: init.signal ?? undefined,
        },
        (res: IncomingMessage) => {
          // A deadline that aborts after the headers errors the body, as the global fetch does. A
          // body delimited by the connection's close would otherwise read as a clean end: a short
          // answer, never a timeout.
          const signal = init.signal;
          if (signal) {
            const abort = () =>
              res.destroy(new DOMException('This operation was aborted', 'AbortError'));
            if (signal.aborted) abort();
            else {
              signal.addEventListener('abort', abort, { once: true });
              res.once('close', () => signal.removeEventListener('abort', abort));
            }
          }
          const out = new Headers();
          for (const [k, v] of Object.entries(res.headers))
            for (const one of Array.isArray(v) ? v : v === undefined ? [] : [v]) out.append(k, one);
          const status = res.statusCode ?? 0;
          if (NULL_BODY.has(status)) res.resume();
          const stream = NULL_BODY.has(status)
            ? null
            : (Readable.toWeb(res) as unknown as ReadableStream<Uint8Array>);
          resolve(new Response(stream, { status, headers: out }));
        },
      );
      req.on('error', reject);
      req.end(body);
    });
}
