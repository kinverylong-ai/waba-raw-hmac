import cjs from './index.js';

export const SIGNATURE_PREFIX = cjs.SIGNATURE_PREFIX;
export const DEFAULT_HEADER_NAME = cjs.DEFAULT_HEADER_NAME;
export const computeSignature = cjs.computeSignature;
export const verifySignature = cjs.verifySignature;
export const rawBodyCapture = cjs.rawBodyCapture;
export const requireMetaHmac = cjs.requireMetaHmac;
export const createFastifyRawBodyParser = cjs.createFastifyRawBodyParser;
export const registerFastifyRawBody = cjs.registerFastifyRawBody;
export const createFastifyPreHandler = cjs.createFastifyPreHandler;

export default cjs;
