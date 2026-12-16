import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import {
  computeSignature,
  verifySignature,
  rawBodyCapture,
  requireMetaHmac,
  createFastifyRawBodyParser,
  registerFastifyRawBody,
  createFastifyPreHandler
} from '../src/index.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../src/index.js');

const SECRET = 'test_app_secret_key_for_unit_tests';
const PAYLOAD = '{"object":"whatsapp_business_account","entry":[{"id":"123"}]}';

function makeMockRes() {
  return {
    statusCode: 200,
    payload: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.payload = body;
      return this;
    }
  };
}

function makeMockReply() {
  return {
    statusCode: 200,
    payload: null,
    code(c) {
      this.statusCode = c;
      return this;
    },
    send(body) {
      this.payload = body;
      return this;
    }
  };
}

test('ESM and CJS expose identical helpers', () => {
  assert.equal(typeof cjs.verifySignature, 'function');
  assert.equal(typeof cjs.requireMetaHmac, 'function');
  assert.equal(cjs.computeSignature(PAYLOAD, SECRET), computeSignature(PAYLOAD, SECRET));
});

test('verifies valid Buffer, string, Uint8Array, and ArrayBuffer payloads', () => {
  const buf = Buffer.from(PAYLOAD, 'utf8');
  const sig = computeSignature(buf, SECRET);
  assert.match(sig, /^sha256=[0-9a-f]{64}$/);
  assert.equal(verifySignature(buf, sig, SECRET), true);
  assert.equal(verifySignature(PAYLOAD, sig, SECRET), true);
  assert.equal(verifySignature(new Uint8Array(buf), sig, SECRET), true);
  assert.equal(verifySignature(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), sig, SECRET), true);
});

test('accepts uppercase hex digest with lowercase sha256= prefix', () => {
  const sig = computeSignature(PAYLOAD, SECRET);
  const upperHexSig = 'sha256=' + sig.slice('sha256='.length).toUpperCase();
  assert.equal(verifySignature(PAYLOAD, upperHexSig, SECRET), true);
});

test('rejects tampered bytes and re-serialized JSON whitespace drift', () => {
  const raw = '{"b": 2, "a": 1}';
  const sig = computeSignature(raw, SECRET);
  assert.equal(verifySignature(raw, sig, SECRET), true);
  assert.equal(verifySignature('{"a":1,"b":2}', sig, SECRET), false);
  assert.equal(verifySignature('{"b": 3, "a": 1}', sig, SECRET), false);
});

test('rejects missing, non-string, array, wrong-prefix, truncated, and non-hex headers', () => {
  const valid = computeSignature(PAYLOAD, SECRET);
  const hex = valid.slice('sha256='.length);

  assert.equal(verifySignature(PAYLOAD, undefined, SECRET), false);
  assert.equal(verifySignature(PAYLOAD, null, SECRET), false);
  assert.equal(verifySignature(PAYLOAD, '', SECRET), false);
  assert.equal(verifySignature(PAYLOAD, [valid], SECRET), false);
  assert.equal(verifySignature(PAYLOAD, 'sha1=' + hex, SECRET), false);
  assert.equal(verifySignature(PAYLOAD, 'SHA256=' + hex, SECRET), false);
  assert.equal(verifySignature(PAYLOAD, hex, SECRET), false);
  assert.equal(verifySignature(PAYLOAD, 'sha256=' + hex.slice(0, 62), SECRET), false);
  assert.equal(verifySignature(PAYLOAD, 'sha256=' + hex + '00', SECRET), false);
  assert.equal(verifySignature(PAYLOAD, 'sha256=' + 'g'.repeat(64), SECRET), false);
  assert.equal(verifySignature(PAYLOAD, 'sha256=' + hex.slice(0, 63) + 'z', SECRET), false);
  assert.equal(verifySignature(PAYLOAD, ' ' + valid, SECRET), false);
});

test('handles Unicode UTF-8 payloads and rejects encoding mismatch', () => {
  const punjabi = '{"text":"ਸਤਿ ਸ੍ਰੀ ਅਕਾਲ"}';
  const utf8Buf = Buffer.from(punjabi, 'utf8');
  const sig = computeSignature(utf8Buf, SECRET);

  assert.equal(verifySignature(utf8Buf, sig, SECRET), true);
  assert.equal(verifySignature(punjabi, sig, SECRET, { encoding: 'utf8' }), true);
  assert.equal(verifySignature(punjabi, sig, SECRET, { encoding: 'latin1' }), false);
  assert.equal(verifySignature(null, sig, SECRET), false);
  assert.equal(verifySignature({ object: 'bad' }, sig, SECRET), false);
});

test('fails closed when appSecret is missing or empty', () => {
  assert.throws(() => computeSignature(PAYLOAD, ''), TypeError);
  assert.throws(() => verifySignature(PAYLOAD, 'sha256=' + 'a'.repeat(64), ''), TypeError);
  assert.throws(() => verifySignature(PAYLOAD, 'sha256=' + 'a'.repeat(64), undefined), TypeError);
  assert.throws(() => requireMetaHmac(''), TypeError);
  assert.throws(() => createFastifyPreHandler(null), TypeError);
});

test('handles empty request bodies accurately', () => {
  const empty = Buffer.alloc(0);
  const sig = computeSignature(empty, SECRET);
  assert.equal(verifySignature(empty, sig, SECRET), true);
  assert.equal(verifySignature('', sig, SECRET), true);
});

test('rawBodyCapture copies Buffer without aliasing caller buffer', () => {
  const req = {};
  const source = Buffer.from(PAYLOAD, 'utf8');
  rawBodyCapture(req, {}, source, 'utf8');
  source[0] = 0x58; // 'X'
  assert.equal(req.rawBody.toString('utf8'), PAYLOAD);
});

test('Express middleware validates rawBody, handles case-insensitive headers, and returns JSON errors', () => {
  const middleware = requireMetaHmac(SECRET);

  // Missing rawBody -> 400
  const resNoRaw = makeMockRes();
  let nextCalled = false;
  middleware({ headers: {} }, resNoRaw, () => { nextCalled = true; });
  assert.equal(nextCalled, false);
  assert.equal(resNoRaw.statusCode, 400);
  assert.deepEqual(resNoRaw.payload, { error: 'raw_body_missing' });

  // Missing header -> 401
  const resMissing = makeMockRes();
  middleware({ rawBody: Buffer.from(PAYLOAD), headers: {} }, resMissing, () => { nextCalled = true; });
  assert.equal(resMissing.statusCode, 401);
  assert.deepEqual(resMissing.payload, { error: 'missing_signature' });

  // Invalid signature -> 401
  const resBad = makeMockRes();
  middleware(
    { rawBody: Buffer.from(PAYLOAD), headers: { 'X-Hub-Signature-256': 'sha256=' + '0'.repeat(64) } },
    resBad,
    () => { nextCalled = true; }
  );
  assert.equal(resBad.statusCode, 401);
  assert.deepEqual(resBad.payload, { error: 'invalid_signature' });

  // Valid signature -> next()
  const sig = computeSignature(PAYLOAD, SECRET);
  const resOk = makeMockRes();
  middleware(
    { rawBody: Buffer.from(PAYLOAD), headers: { 'X-Hub-Signature-256': sig } },
    resOk,
    () => { nextCalled = true; }
  );
  assert.equal(nextCalled, true);
});

test('Express middleware supports custom statusCode and onFailure hook', () => {
  let seenReason = null;
  const middleware = requireMetaHmac(SECRET, {
    statusCode: 403,
    onFailure(_req, res, _next, reason) {
      seenReason = reason;
      return res.status(403).json({ rejected: reason });
    }
  });
  const res = makeMockRes();
  middleware({ rawBody: Buffer.from(PAYLOAD), headers: { 'x-hub-signature-256': 'sha1=bad' } }, res, () => {});
  assert.equal(seenReason, 'invalid_signature');
  assert.equal(res.statusCode, 403);
  assert.deepEqual(res.payload, { rejected: 'invalid_signature' });
});

test('Fastify parser and preHandler preserve rawBody and enforce HMAC', async () => {
  let registered = null;
  const fakeFastify = {
    addContentTypeParser(contentType, opts, fn) {
      registered = { contentType, opts, fn };
    }
  };
  registerFastifyRawBody(fakeFastify);
  assert.equal(registered.contentType, 'application/json');
  assert.equal(registered.opts.parseAs, 'buffer');

  const req = { headers: {} };
  await new Promise((resolve, reject) => {
    registered.fn(req, Buffer.from(PAYLOAD, 'utf8'), (err, parsed) => {
      if (err) return reject(err);
      req.body = parsed;
      return resolve();
    });
  });
  assert.equal(req.rawBody.toString('utf8'), PAYLOAD);
  assert.equal(req.body.object, 'whatsapp_business_account');

  const preHandler = createFastifyPreHandler(SECRET);

  // Invalid signature
  const replyBad = makeMockReply();
  await preHandler({ rawBody: req.rawBody, headers: { 'x-hub-signature-256': 'sha256=' + 'f'.repeat(64) } }, replyBad);
  assert.equal(replyBad.statusCode, 401);
  assert.deepEqual(replyBad.payload, { error: 'invalid_signature' });

  // Valid signature returns undefined (allows handler to proceed)
  const replyOk = makeMockReply();
  const out = await preHandler(
    { rawBody: req.rawBody, headers: { 'x-hub-signature-256': computeSignature(PAYLOAD, SECRET) } },
    replyOk
  );
  assert.equal(out, undefined);
  assert.equal(replyOk.statusCode, 200);

  // Invalid JSON in parser surfaces 400 error
  const spec = createFastifyRawBodyParser();
  await new Promise((resolve) => {
    spec.parser({}, Buffer.from('{bad', 'utf8'), (err) => {
      assert.ok(err instanceof SyntaxError);
      assert.equal(err.statusCode, 400);
      resolve();
    });
  });
});
