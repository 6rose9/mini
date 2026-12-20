import { NextResponse } from 'next/server';
import { expressApiUrl, getSecret, signHex, verifyHex } from '@/lib/hmac';

export const runtime = 'nodejs';

/**
 * POST /api/round-trip — Mode D: BOTH request and response hashed (production pattern)
 *
 * Signs the outgoing request (server-side secret), forwards it to Express,
 * then verifies Express's signed response with the same secret. Two
 * signatures, two verdicts — the browser never touches the key.
 *
 * Body: {
 *   payload: object,
 *   tamperRequest?: boolean,   // alter body AFTER signing (request MITM)
 *   tamperResponse?: boolean,  // alter response bytes BEFORE verifying (response MITM)
 * }
 */
export async function POST(req: Request) {
  let input: { payload?: unknown; tamperRequest?: boolean; tamperResponse?: boolean };
  try {
    input = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  if (input.payload === undefined || input.payload === null) {
    return NextResponse.json({ error: 'Missing "payload" field' }, { status: 400 });
  }

  const secret = getSecret();

  // ---- 1. Sign the request -------------------------------------------------
  const rawSigned = JSON.stringify(input.payload);
  const requestSignature = signHex(rawSigned, secret);

  // Simulated request-side MITM: altered body, original signature.
  const rawSent = input.tamperRequest
    ? JSON.stringify({ ...(input.payload as object), tampered: 'request' })
    : rawSigned;

  const upstream = await fetch(`${expressApiUrl()}/api/round-trip`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Signature': requestSignature,
    },
    body: rawSent,
  });

  const responseText = await upstream.text();
  const responseSignature = upstream.headers.get('X-Response-Signature');

  let requestResult: unknown;
  try {
    requestResult = JSON.parse(responseText);
  } catch {
    requestResult = { error: 'Non-JSON response from Express' };
  }

  const requestVerified =
    upstream.status === 200 &&
    typeof requestResult === 'object' &&
    requestResult !== null &&
    (requestResult as { requestVerified?: boolean }).requestVerified === true;

  // ---- 2. Verify the response ---------------------------------------------
  let textToVerify = responseText;
  if (input.tamperResponse) {
    try {
      const obj = JSON.parse(responseText);
      obj.echo = { ...(obj.echo ?? {}), hijacked: true };
      textToVerify = JSON.stringify(obj);
    } catch {
      textToVerify = 'not-valid-json';
    }
  }

  let responseVerified = false;
  let responseReason: string | undefined;

  if (!responseSignature) {
    responseReason =
      'No X-Response-Signature header — the request was rejected, so Express never signed a response.';
  } else {
    responseVerified = verifyHex(textToVerify, responseSignature, secret);
    if (!responseVerified) {
      responseReason = input.tamperResponse
        ? 'Response signature mismatch: the response body was altered after Express signed it.'
        : 'Response signature mismatch.';
    }
  }

  return NextResponse.json({
    request: {
      signedBy: 'Next.js route handler (server-side secret)',
      signature: requestSignature,
      signedPayload: rawSigned,
      transmittedPayload: rawSent,
      tampered: Boolean(input.tamperRequest),
      statusCode: upstream.status,
      verified: requestVerified,
      result: requestResult,
    },
    response: {
      signedBy: 'Express (header X-Response-Signature), verified by Next.js route handler',
      signature: responseSignature,
      signedPayload: responseSignature ? responseText : null,
      transmittedPayload: responseSignature && input.tamperResponse ? textToVerify : null,
      tampered: Boolean(input.tamperResponse),
      statusCode: upstream.status,
      verified: responseVerified,
      reason: responseReason,
      payload: responseVerified ? safeParse(textToVerify) : null,
      payloadIfRejected: responseVerified ? null : safeParse(textToVerify),
    },
  });
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}
