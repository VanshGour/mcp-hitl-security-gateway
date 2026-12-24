import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { config } from '../config.js';

function sortDeep(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortDeep);
  }
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      sorted[key] = sortDeep(obj[key]);
    }
    return sorted;
  }
  return value;
}

/** Compute deterministic SHA-256 over canonical sorted JSON arguments to prevent TOCTOU tampering. */
export function canonicalArgsHash(args: Record<string, unknown>): string {
  const canonical = JSON.stringify(sortDeep(args));
  return crypto.createHash('sha256').update(canonical, 'utf-8').digest('hex');
}

/** Create a single-use HMAC-SHA256 signed approval token bound to exact request arguments. */
export function signApprovalToken(
  requestId: string,
  argsHash: string,
  approver: string,
  expiresAt: Date,
): string {
  const nonce = crypto.randomBytes(12).toString('hex');
  const expTs = Math.floor(expiresAt.getTime() / 1000);
  const message = `${requestId}|${argsHash}|${approver}|${expTs}|${nonce}`;
  const sig = crypto.createHmac('sha256', config.secretKey).update(message, 'utf-8').digest('hex');
  return `${message}|${sig}`;
}

/** Verify cryptographic signature, argument hash binding, and TTL expiration. */
export function verifyApprovalToken(
  token: string,
  expectedRequestId: string,
  expectedArgsHash: string,
  now = new Date(),
): { valid: boolean; reason: string } {
  const parts = token.split('|');
  if (parts.length !== 6) {
    return { valid: false, reason: 'Malformed approval token.' };
  }

  const [reqId, argsHash, approver, expStr, nonce, providedSig] = parts;
  const message = `${reqId}|${argsHash}|${approver}|${expStr}|${nonce}`;
  const expectedSig = crypto.createHmac('sha256', config.secretKey).update(message, 'utf-8').digest('hex');

  const providedBuf = Buffer.from(providedSig, 'utf-8');
  const expectedBuf = Buffer.from(expectedSig, 'utf-8');
  if (providedBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(providedBuf, expectedBuf)) {
    return { valid: false, reason: 'Invalid approval signature.' };
  }
  if (reqId !== expectedRequestId) {
    return { valid: false, reason: 'Approval token does not match request ID.' };
  }

  const hashA = Buffer.from(argsHash, 'utf-8');
  const hashB = Buffer.from(expectedArgsHash, 'utf-8');
  if (hashA.length !== hashB.length || !crypto.timingSafeEqual(hashA, hashB)) {
    return { valid: false, reason: 'Argument hash mismatch detected (potential TOCTOU tampering).' };
  }

  const expTs = Number.parseInt(expStr, 10);
  if (Number.isNaN(expTs)) {
    return { valid: false, reason: 'Invalid token expiration.' };
  }
  if (Math.floor(now.getTime() / 1000) > expTs) {
    return { valid: false, reason: 'Approval token has expired.' };
  }

  return { valid: true, reason: `Verified approval signed by ${approver}.` };
}

export interface ReviewerClaims {
  sub: string;
  role: string;
  iat?: number;
  exp?: number;
}

export function createUserJwt(username: string, role = 'reviewer', ttlHours = 12): string {
  return jwt.sign({ sub: username, role }, config.secretKey, {
    algorithm: 'HS256',
    expiresIn: `${ttlHours}h`,
  });
}

export function decodeUserJwt(token: string): ReviewerClaims {
  return jwt.verify(token, config.secretKey, { algorithms: ['HS256'] }) as ReviewerClaims;
}
