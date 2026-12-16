# waba-raw-hmac

Zero-dependency Node.js (ESM + CJS) verifier for Meta WhatsApp Cloud API `X-Hub-Signature-256` webhook signatures against raw wire bytes using `crypto.timingSafeEqual`.

## Why this exists

Two bugs break webhook verification in real WhatsApp Cloud API deployments:

1. Hashing `JSON.stringify(req.body)` instead of the raw request buffer fails whenever key ordering, whitespace, or Unicode escaping shifts.
2. Wrapping verification in `if (process.env.META_APP_SECRET)` silently disables auth the day an `.env` variable goes missing.

This package verifies exact raw bytes and throws a `TypeError` immediately if `appSecret` is empty or not a string.

## Install

Node.js 18+ required. No runtime dependencies.

```bash
npm install github:kinverylong-ai/waba-raw-hmac
```

## Express usage

```js
import express from 'express';
import { rawBodyCapture, requireMetaHmac } from 'waba-raw-hmac';

const app = express();
app.use(express.json({ limit: '5mb', verify: rawBodyCapture }));

app.post('/webhook', requireMetaHmac(process.env.META_APP_SECRET), (req, res) => {
  res.sendStatus(200);
});
```

CommonJS works the same way via `require('waba-raw-hmac')`.

## Fastify usage

```js
import Fastify from 'fastify';
import { registerFastifyRawBody, createFastifyPreHandler } from 'waba-raw-hmac';

const fastify = Fastify();
registerFastifyRawBody(fastify);

fastify.post(
  '/webhook',
  { preHandler: createFastifyPreHandler(process.env.META_APP_SECRET) },
  async () => ({ ok: true })
);
```

## Low-level API

- `verifySignature(rawBody, signatureHeader, appSecret, options?)`: returns `boolean`. Accepts `Buffer`, `TypedArray`, `ArrayBuffer`, or `string` (default UTF-8). Rejects missing headers, arrays, wrong prefixes (`sha1=`, `SHA256=`), truncated digests, and non-hex characters before calling `crypto.timingSafeEqual`.
- `computeSignature(rawBody, appSecret, options?)`: returns `sha256=<64-hex-chars>` for test fixtures or outbound signing.
- `rawBodyCapture(req, res, buf, encoding)`: `express.json` `verify` hook that copies raw bytes into `req.rawBody` so later buffer reuse cannot mutate them.
- `requireMetaHmac(appSecret, options?)`: Express middleware returning `400 raw_body_missing` if `req.rawBody` was not captured, or `401` (`missing_signature` / `invalid_signature`). Supports `headerName`, `rawBodyProperty`, `statusCode`, and `onFailure`.
- `registerFastifyRawBody(fastify, options?)` and `createFastifyPreHandler(appSecret, options?)`: Fastify content-type parser and preHandler equivalents.

## Running tests

```bash
npm test
```

The suite runs on `node:test` and covers ESM/CJS parity, valid raw types, re-serialized JSON drift, malformed headers, uppercase hex digests, Unicode UTF-8 vs Latin-1 mismatch, empty bodies, fail-closed missing secrets, Express middleware, and Fastify parser hooks.

## Limitations

- Verifies HMAC authenticity only. It does not handle Meta's `GET` webhook handshake (`hub.verify_token`), replay protection, or message idempotency (pair webhook delivery IDs with a short-TTL Redis `SET key 1 EX 60 NX` lock or database constraint).
- Holding `req.rawBody` duplicates the payload buffer in memory per request, so always configure a body size `limit` in Express or Fastify.
- Does not strip whitespace around signature headers or accept non-`sha256=` prefixes.

## Production notes

Extracted from our direct Meta Cloud API webhook stack documented in the [CP System B2B WhatsApp sales bot breakdown](https://www.gurdharam.com/blog/cp-system-b2b-whatsapp-sales-bot) and [direct Meta Cloud API WhatsApp bots by Gurdharam Enterprise](https://www.gurdharam.com/products/fizens).

## License

MIT. Built by Gurdharam Enterprise (`UDYAM-PB-03-0079744`).
