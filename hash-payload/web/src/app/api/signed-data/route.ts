import { NextResponse } from 'next/server';
import { expressApiUrl, getSecret, verifyHex } from '@/lib/hmac';

export const runtime = 'nodejs';

/**
 * GET /api/signed-data?tamper=1 — Mode C: "Server signs the response"
 *
 * Express signs its response body; this route handler VERIFIES that signature
 * server-side before handing anything to the browser. The secret never leaves
 * the server, and the browser only ever sees verified data.
 *
 * tamper=1 simulates an attacker modifying the response in transit between
 * Express and the Next.js server — verification then fails.
 */
export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const tamper = searchParams.get('tamper') === '1';

  const upstream = await fetch(`${expressApiUrl()}/api/data`);
  const receivedText = await upstream.text();
  const signature = upstream.headers.get('X-Response-Signature');

  // What we actually verify: the exact bytes Express sent (plus the simulated
  // tamper, if requested).
  let textToVerify = receivedText;
  if (tamper) {
    try {
      const obj = JSON.parse(receivedText);
      obj.message = 'Hijacked by a man-in-the-middle';
      textToVerify = JSON.stringify(obj);
    } catch {
      textToVerify = 'not-valid-json';
    }
  }

  const verified = verifyHex(textToVerify, signature, getSecret());

  return NextResponse.json({
    verified,
    tampered: tamper,
    signature,
    verifiedBytes: textToVerify.length,
    payload: verified ? JSON.parse(textToVerify) : null,
    payloadIfRejected: verified ? null : safeParse(textToVerify),
  });
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}
