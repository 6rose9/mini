/**
 * Browser-side HMAC (Web Crypto API) — used by the "Browser signs requests"
 * LEARNING mode only.
 *
 * Web Crypto requires a secure context; http://localhost counts as secure.
 */
export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// Not a secret, so it is safe as a plain constant — unlike HMAC_SECRET,
// which must NEVER appear behind a NEXT_PUBLIC_ prefix.
export const EXPRESS_BASE = 'http://localhost:4000';
