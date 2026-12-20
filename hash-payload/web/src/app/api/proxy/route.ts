import { NextResponse } from 'next/server';
import { expressApiUrl, getSecret, signHex } from '@/lib/hmac';

export const runtime = 'nodejs';

/**
 * POST /api/proxy — Mode B: "Next.js proxy signs the request" (production pattern)
 *
 * The browser NEVER holds the HMAC secret. It sends the payload here; this
 * server-side route handler signs it and forwards the signed request to
 * Express. The signature would be computed exactly like this in any
 * server-to-server or BFF (backend-for-frontend) call.
 *
 * Body: { payload: object, tamper?: boolean }
 *   tamper = true simulates an attacker altering the body AFTER signing
 *   (a man-in-the-middle between the signer and the verifier).
 */
export async function POST(req: Request) {
  let input: { payload?: unknown; tamper?: boolean };
  try {
    input = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  if (input.payload === undefined || input.payload === null) {
    return NextResponse.json({ error: 'Missing "payload" field' }, { status: 400 });
  }

  const secret = getSecret();

  // The exact bytes that get signed (and normally also transmitted).
  const rawSigned = JSON.stringify(input.payload);
  const signature = signHex(rawSigned, secret);

  // Simulated MITM: alter the payload after it was signed, before it is sent.
  const rawSent = input.tamper
    ? JSON.stringify({ ...(input.payload as object), tampered: true })
    : rawSigned;

  const upstream = await fetch(`${expressApiUrl()}/api/verify-request`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Signature': signature,
    },
    body: rawSent,
  });

  const result = await upstream.json();

  return NextResponse.json({
    signedBy: 'Next.js route handler (server-side secret)',
    signature,
    signedPayload: rawSigned,
    transmittedPayload: rawSent,
    tampered: Boolean(input.tamper),
    upstreamStatus: upstream.status,
    result,
  });
}
