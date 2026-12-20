import crypto from 'node:crypto';

/**
 * Compute an HMAC-SHA256 over the exact bytes that will be transmitted,
 * returned as a lowercase hex string.
 *
 * Rule #1 of payload signing: sign the RAW body (the exact string you send),
 * never a re-serialized copy of it. If the signer and the verifier ever
 * serialize the same object differently, verification fails mysteriously.
 */
export function signRaw(rawBody, secret) {
  return crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
}

/**
 * Constant-time comparison of an incoming signature against the expected one.
 * Never use `===` on secrets/signatures: string comparison short-circuits and
 * leaks how many leading bytes matched (timing side channel).
 */
export function verifyRaw(rawBody, signature, secret) {
  if (typeof signature !== 'string' || !/^[0-9a-f]{64}$/.test(signature)) {
    return false;
  }
  const expected = signRaw(rawBody, secret);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(signature, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
