'use strict';

const crypto = require('node:crypto');

const SIGNATURE_PREFIX = 'sha256=';
const HEX_DIGEST_PATTERN = /^[0-9a-f]{64}$/i;
const DEFAULT_HEADER_NAME = 'x-hub-signature-256';

function assertSecret(appSecret) {
  if (typeof appSecret !== 'string' || appSecret.length === 0) {
    throw new TypeError('waba-raw-hmac: appSecret must be a non-empty string');
  }
}

function toRawBuffer(rawBody, encoding = 'utf8') {
  if (Buffer.isBuffer(rawBody)) {
    return rawBody;
  }
  if (typeof rawBody === 'string') {
    return Buffer.from(rawBody, encoding);
  }
  if (rawBody instanceof ArrayBuffer) {
    return Buffer.from(rawBody);
  }
  if (ArrayBuffer.isView(rawBody)) {
    return Buffer.from(rawBody.buffer, rawBody.byteOffset, rawBody.byteLength);
  }
  return null;
}

function computeSignature(rawBody, appSecret, options = {}) {
  assertSecret(appSecret);
  const bodyBuffer = toRawBuffer(rawBody, options.encoding);
  if (bodyBuffer === null) {
    throw new TypeError('waba-raw-hmac: rawBody must be a Buffer, TypedArray, ArrayBuffer, or string');
  }
  const digest = crypto.createHmac('sha256', appSecret).update(bodyBuffer).digest('hex');
  return SIGNATURE_PREFIX + digest;
}

function verifySignature(rawBody, signatureHeader, appSecret, options = {}) {
  assertSecret(appSecret);

  if (typeof signatureHeader !== 'string') {
    return false;
  }
  if (!signatureHeader.startsWith(SIGNATURE_PREFIX)) {
    return false;
  }

  const providedHex = signatureHeader.slice(SIGNATURE_PREFIX.length);
  if (!HEX_DIGEST_PATTERN.test(providedHex)) {
    return false;
  }

  const bodyBuffer = toRawBuffer(rawBody, options.encoding);
  if (bodyBuffer === null) {
    return false;
  }

  const expectedDigest = crypto.createHmac('sha256', appSecret).update(bodyBuffer).digest();
  const providedDigest = Buffer.from(providedHex, 'hex');

  if (expectedDigest.length !== providedDigest.length) {
    return false;
  }

  return crypto.timingSafeEqual(expectedDigest, providedDigest);
}

function rawBodyCapture(req, _res, buf, encoding) {
  if (buf && buf.length > 0) {
    req.rawBody = Buffer.isBuffer(buf)
      ? Buffer.from(buf)
      : Buffer.from(String(buf), encoding || 'utf8');
  } else {
    req.rawBody = Buffer.alloc(0);
  }
}

function readHeader(headers, headerName) {
  if (!headers || typeof headers !== 'object') {
    return undefined;
  }
  const target = headerName.toLowerCase();
  if (Object.prototype.hasOwnProperty.call(headers, target)) {
    return headers[target];
  }
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      return headers[key];
    }
  }
  return undefined;
}

function requireMetaHmac(appSecret, options = {}) {
  assertSecret(appSecret);
  const headerName = (options.headerName || DEFAULT_HEADER_NAME).toLowerCase();
  const rawBodyProperty = options.rawBodyProperty || 'rawBody';
  const statusCode = Number.isInteger(options.statusCode) ? options.statusCode : 401;
  const onFailure = typeof options.onFailure === 'function' ? options.onFailure : null;

  return function metaHmacMiddleware(req, res, next) {
    const rawBody = req ? req[rawBodyProperty] : undefined;
    if (toRawBuffer(rawBody, options.encoding) === null) {
      if (onFailure) {
        return onFailure(req, res, next, 'raw_body_missing');
      }
      return res.status(400).json({ error: 'raw_body_missing' });
    }

    const headerValue = readHeader(req.headers, headerName);
    if (!verifySignature(rawBody, headerValue, appSecret, options)) {
      const reason = typeof headerValue === 'string' && headerValue.length > 0
        ? 'invalid_signature'
        : 'missing_signature';
      if (onFailure) {
        return onFailure(req, res, next, reason);
      }
      return res.status(statusCode).json({ error: reason });
    }

    return next();
  };
}

function createFastifyRawBodyParser(options = {}) {
  const rawBodyProperty = options.rawBodyProperty || 'rawBody';
  const parseJson = typeof options.parseJson === 'function' ? options.parseJson : JSON.parse;

  return {
    parseAs: 'buffer',
    parser(req, body, done) {
      const raw = Buffer.isBuffer(body) ? Buffer.from(body) : Buffer.from(String(body || ''), 'utf8');
      req[rawBodyProperty] = raw;
      if (raw.length === 0) {
        return done(null, {});
      }
      try {
        return done(null, parseJson(raw.toString(options.encoding || 'utf8')));
      } catch (err) {
        err.statusCode = 400;
        return done(err);
      }
    }
  };
}

function registerFastifyRawBody(fastify, options = {}) {
  const contentType = options.contentType || 'application/json';
  const spec = createFastifyRawBodyParser(options);
  fastify.addContentTypeParser(contentType, { parseAs: spec.parseAs }, spec.parser);
}

function createFastifyPreHandler(appSecret, options = {}) {
  assertSecret(appSecret);
  const headerName = (options.headerName || DEFAULT_HEADER_NAME).toLowerCase();
  const rawBodyProperty = options.rawBodyProperty || 'rawBody';
  const statusCode = Number.isInteger(options.statusCode) ? options.statusCode : 401;

  return async function metaHmacPreHandler(request, reply) {
    const rawBody = request ? request[rawBodyProperty] : undefined;
    if (toRawBuffer(rawBody, options.encoding) === null) {
      return reply.code(400).send({ error: 'raw_body_missing' });
    }
    const headerValue = readHeader(request.headers, headerName);
    if (!verifySignature(rawBody, headerValue, appSecret, options)) {
      const reason = typeof headerValue === 'string' && headerValue.length > 0
        ? 'invalid_signature'
        : 'missing_signature';
      return reply.code(statusCode).send({ error: reason });
    }
    return undefined;
  };
}

module.exports = {
  SIGNATURE_PREFIX,
  DEFAULT_HEADER_NAME,
  computeSignature,
  verifySignature,
  rawBodyCapture,
  requireMetaHmac,
  createFastifyRawBodyParser,
  registerFastifyRawBody,
  createFastifyPreHandler
};
