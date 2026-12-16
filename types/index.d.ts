export const SIGNATURE_PREFIX: 'sha256=';
export const DEFAULT_HEADER_NAME: 'x-hub-signature-256';

export type RawBodyInput = Buffer | ArrayBufferView | ArrayBuffer | string;

export interface VerifyOptions {
  encoding?: BufferEncoding;
}

export interface MiddlewareOptions extends VerifyOptions {
  headerName?: string;
  rawBodyProperty?: string;
  statusCode?: number;
  onFailure?: (req: unknown, res: unknown, next: () => void, reason: 'raw_body_missing' | 'missing_signature' | 'invalid_signature') => unknown;
}

export interface FastifyParserOptions extends VerifyOptions {
  contentType?: string;
  rawBodyProperty?: string;
  parseJson?: (text: string) => unknown;
}

export function computeSignature(rawBody: RawBodyInput, appSecret: string, options?: VerifyOptions): string;
export function verifySignature(rawBody: unknown, signatureHeader: unknown, appSecret: string, options?: VerifyOptions): boolean;
export function rawBodyCapture(req: { rawBody?: Buffer }, res: unknown, buf: Buffer | string | undefined, encoding?: BufferEncoding): void;
export function requireMetaHmac(appSecret: string, options?: MiddlewareOptions): (req: any, res: any, next: () => void) => unknown;
export function createFastifyRawBodyParser(options?: FastifyParserOptions): {
  parseAs: 'buffer';
  parser: (req: any, body: Buffer | string, done: (err: Error | null, parsed?: unknown) => void) => void;
};
export function registerFastifyRawBody(fastify: any, options?: FastifyParserOptions): void;
export function createFastifyPreHandler(appSecret: string, options?: MiddlewareOptions): (request: any, reply: any) => Promise<unknown>;
