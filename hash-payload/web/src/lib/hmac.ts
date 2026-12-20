import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Server-side HMAC helpers for Next.js Route Handlers.
 *
 * The secret is loaded from the ROOT .env (never from NEXT_PUBLIC_* vars,
 * which would be baked into the client bundle and visible to everyone).
 */
export function getSecret(): string {
  if (!process.env.HMAC_SECRET) {
    const envPath = path.resolve(process.cwd(), '..', '.env');
    if (fs.existsSync(envPath)) {
      process.loadEnvFile(envPath);
    }
  }
  if (!process.env.HMAC_SECRET) {
    throw new Error(
      'HMAC_SECRET is not set — run `npm run setup` in the project root to create a .env.'
    );
  }
  return process.env.HMAC_SECRET;
}

export function signHex(raw: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(raw).digest('hex');
}

export function verifyHex(raw: string, signature: string | null | undefined, secret: string): boolean {
  if (!signature || !/^[0-9a-f]{64}$/.test(signature)) return false;
  const expected = signHex(raw, secret);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(signature, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function expressApiUrl(): string {
  return process.env.EXPRESS_API_URL || 'http://localhost:4000';
}
