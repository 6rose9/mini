'use client';

import { useState } from 'react';
import { EXPRESS_BASE, hmacSha256Hex } from '@/lib/client-hmac';

type Mode = 'browser' | 'proxy' | 'response' | 'roundtrip';

/** One verification half (request or response). */
interface RunResult {
  verified: boolean;
  signature: string | null;
  signedBy: string;
  signedPayload: string | null;
  transmittedPayload: string | null;
  statusCode: number | null;
  tampered: boolean;
  response: unknown;
  reason?: string;
  /** Sub-label when a run reports both directions (round-trip mode). */
  label?: string;
  /** Present only on the request half of a round-trip run. */
  responseHalf?: RunResult;
}

interface ModeInfo {
  label: string;
  short: string;
  flow: string[];
  banner: 'warn' | 'ok';
  bannerText: string;
  verdict: 'demo' | 'prod';
  verdictLabel: string;
  blurb: string;
}

const MODES: Record<Mode, ModeInfo> = {
  browser: {
    label: '1 · Browser signs request',
    short: 'Browser → Express',
    flow: ['Browser (Web Crypto)', 'HMAC + X-Signature', 'Express verifies'],
    banner: 'warn',
    bannerText:
      'LEARNING ONLY — the HMAC key is fetched by the browser from /api/demo-key, so anyone can read it. Never ship a secret key to browser code.',
    verdict: 'demo',
    verdictLabel: 'DEMO ONLY',
    blurb:
      'The browser computes HMAC-SHA256 over the raw JSON body with the Web Crypto API and sends it in an X-Signature header. Great for understanding the math — useless in production because the key lives with the attacker.',
  },
  proxy: {
    label: '2 · Next.js proxy signs request',
    short: 'Browser → Next.js (sign) → Express',
    flow: ['Browser', 'POST /api/proxy', 'Route handler signs', 'Express verifies'],
    banner: 'ok',
    bannerText:
      'PRODUCTION PATTERN — the secret stays in the Next.js server (root .env, no NEXT_PUBLIC_). The browser only ever sees the payload it already knows.',
    verdict: 'prod',
    verdictLabel: 'PRODUCTION',
    blurb:
      'The browser posts the payload to a Next.js Route Handler. That server-side handler signs the raw bytes with HMAC_SECRET and forwards the signed request to Express. Same pattern used for BFF and server-to-server calls.',
  },
  response: {
    label: '3 · Server signs response',
    short: 'Next.js → Express (signed response) → verified',
    flow: ['Express signs body', 'X-Response-Signature', 'Next.js verifies', 'Browser'],
    banner: 'ok',
    bannerText:
      'PRODUCTION PATTERN — Express signs, Next.js verifies server-side with the shared secret. The browser only receives data that already passed verification.',
    verdict: 'prod',
    verdictLabel: 'PRODUCTION',
    blurb:
      'Express signs its response body and returns the signature in X-Response-Signature. A Next.js Route Handler verifies it with the shared secret before anything reaches the browser, so a tampered response is rejected at the server edge.',
  },
  roundtrip: {
    label: '4 · Round-trip (both hashed)',
    short: 'signed request ⇄ signed response',
    flow: [
      'Next.js signs request',
      'Express verifies',
      'Express signs response',
      'Next.js verifies',
    ],
    banner: 'ok',
    bannerText:
      'PRODUCTION PATTERN — BOTH payloads are hashed in one call: the request body is verified before Express processes it, and the response body is verified before it reaches the browser. One secret, two signatures, two verdicts.',
    verdict: 'prod',
    verdictLabel: 'PRODUCTION',
    blurb:
      'The full integrity loop. The request carries X-Signature; Express checks it with a constant-time compare, then signs its own response with X-Response-Signature, which the Next.js route handler checks before returning anything to you.',
  },
};

const DEFAULT_PAYLOAD = `{
  "userId": "usr_1024",
  "action": "transfer",
  "amount": 250,
  "currency": "USD"
}`;

const TAMPER_NOTE =
  "The bytes that arrived no longer match the signature — exactly what an attacker's edit looks like to the verifier.";

async function runBrowserMode(payload: unknown, tamper: boolean): Promise<RunResult> {
  const raw = JSON.stringify(payload);

  // ⚠ Demo shortcut: in a real app this key would never reach the browser.
  const keyRes = await fetch(`${EXPRESS_BASE}/api/demo-key`);
  if (!keyRes.ok) throw new Error('Could not fetch demo key — is Express running on :4000?');
  const { key } = await keyRes.json();

  const signature = await hmacSha256Hex(key, raw);

  // Simulated MITM: sign the original, transmit a modified body.
  const transmitted = tamper ? JSON.stringify({ ...(payload as object), tampered: true }) : raw;

  const res = await fetch(`${EXPRESS_BASE}/api/verify-request`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Signature': signature },
    body: transmitted,
  });
  const data = await res.json();

  return {
    verified: data.verified === true,
    signature,
    signedBy: 'Browser — Web Crypto API (key from /api/demo-key)',
    signedPayload: raw,
    transmittedPayload: transmitted,
    statusCode: res.status,
    tampered: tamper,
    response: data,
    reason: data.error,
  };
}

async function runProxyMode(payload: unknown, tamper: boolean): Promise<RunResult> {
  const res = await fetch('/api/proxy', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ payload, tamper }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `Proxy failed (${res.status})`);

  return {
    verified: data.result?.verified === true,
    signature: data.signature,
    signedBy: data.signedBy,
    signedPayload: data.signedPayload,
    transmittedPayload: data.transmittedPayload,
    statusCode: data.upstreamStatus,
    tampered: data.tampered,
    response: data.result,
    reason: data.result?.error,
  };
}

async function runResponseMode(tamper: boolean): Promise<RunResult> {
  const res = await fetch(`/api/signed-data${tamper ? '?tamper=1' : ''}`);
  if (!res.ok) throw new Error(`signed-data failed (${res.status}) — is Express running on :4000?`);
  const data = await res.json();

  return {
    verified: data.verified === true,
    signature: data.signature,
    signedBy: 'Express signs the response; Next.js route handler verifies it',
    signedPayload: `raw response body (${data.verifiedBytes} bytes)`,
    transmittedPayload: tamper ? '(response body altered in transit — simulated)' : null,
    statusCode: res.status,
    tampered: data.tampered,
    response: data.verified
      ? { verified: true, payload: data.payload }
      : { verified: false, error: 'Response signature rejected', received: data.payloadIfRejected },
    reason: data.verified ? undefined : 'Response signature rejected — body altered after signing.',
  };
}

async function runRoundtripMode(
  payload: unknown,
  tamperRequest: boolean,
  tamperResponse: boolean
): Promise<RunResult> {
  const res = await fetch('/api/round-trip', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ payload, tamperRequest, tamperResponse }),
  });
  if (!res.ok) throw new Error(`Round-trip route failed (${res.status})`);
  const data = await res.json();

  const req = data.request;
  const resHalf = data.response;

  return {
    label: 'REQUEST',
    verified: req.verified === true,
    signature: req.signature,
    signedBy: req.signedBy,
    signedPayload: req.signedPayload,
    transmittedPayload: req.transmittedPayload,
    statusCode: req.statusCode,
    tampered: req.tampered,
    response: req.result,
    reason: req.verified ? undefined : req.result?.error,
    responseHalf: {
      label: 'RESPONSE',
      verified: resHalf.verified === true,
      signature: resHalf.signature,
      signedBy: resHalf.signedBy,
      signedPayload: resHalf.signedPayload,
      transmittedPayload: resHalf.transmittedPayload,
      statusCode: null,
      tampered: resHalf.tampered,
      response: resHalf.verified
        ? { verified: true, payload: resHalf.payload }
        : { verified: false, error: resHalf.reason, received: resHalf.payloadIfRejected },
      reason: resHalf.verified ? undefined : resHalf.reason,
    },
  };
}

function HalfView({ half, divided }: { half: RunResult; divided?: boolean }) {
  return (
    <div className={divided ? 'half divided' : 'half'}>
      {half.label && <div className="half-label">{half.label} verification</div>}

      <div className="result-head">
        <span className={`badge ${half.verified ? 'ok' : 'bad'}`}>
          {half.verified ? '✓ VERIFIED' : '✕ REJECTED (401)'}
        </span>
        <span className="badge demo" style={{ opacity: 0.85 }}>
          tamper: {half.tampered ? 'ON' : 'off'}
        </span>
      </div>

      {!half.verified && <p className="diff-note">{half.reason ?? TAMPER_NOTE}</p>}

      <dl className="kv">
        <dt>Signed by</dt>
        <dd>{half.signedBy}</dd>
        {half.statusCode !== null && (
          <>
            <dt>HTTP status</dt>
            <dd>{half.statusCode}</dd>
          </>
        )}
        <dt>Signature</dt>
        <dd>{half.signature ?? '—'}</dd>
      </dl>

      {half.signedPayload && (
        <>
          <div className="block-label">Bytes that were signed</div>
          <pre className="block">{half.signedPayload}</pre>
        </>
      )}

      {half.transmittedPayload && half.transmittedPayload !== half.signedPayload && (
        <>
          <div className="block-label">Bytes actually transmitted (tampered)</div>
          <pre className="block">{half.transmittedPayload}</pre>
        </>
      )}

      <div className="block-label">Server response</div>
      <pre className="block">{JSON.stringify(half.response, null, 2)}</pre>
    </div>
  );
}

export default function Playground() {
  const [mode, setMode] = useState<Mode>('roundtrip');
  const [payloadText, setPayloadText] = useState(DEFAULT_PAYLOAD);
  const [tamper, setTamper] = useState(false);
  const [tamperResponse, setTamperResponse] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<RunResult | null>(null);

  const info = MODES[mode];
  const usesEditor = mode !== 'response';
  const isRoundtrip = mode === 'roundtrip';

  async function handleRun() {
    setError(null);
    setResult(null);

    let payload: unknown = null;
    if (usesEditor) {
      try {
        payload = JSON.parse(payloadText);
      } catch (e) {
        setError(`Invalid JSON payload: ${(e as Error).message}`);
        return;
      }
    }

    setLoading(true);
    try {
      const r =
        mode === 'browser'
          ? await runBrowserMode(payload, tamper)
          : mode === 'proxy'
            ? await runProxyMode(payload, tamper)
            : mode === 'response'
              ? await runResponseMode(tamper)
              : await runRoundtripMode(payload, tamper, tamperResponse);
      setResult(r);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  function switchMode(m: Mode) {
    setMode(m);
    setResult(null);
    setError(null);
  }

  return (
    <main className="container">
      <header className="header">
        <h1>HMAC Payload Signing Playground</h1>
        <p>
          Learn how to hash request payloads with <span className="mono">HMAC-SHA256</span> —
          Next.js frontend, Express backend, no database. Sign a payload, send it, then
          flip the tamper switches to watch verification fail. Tab 4 hashes{' '}
          <strong>both request and response</strong> in one round-trip.
        </p>
      </header>

      <nav className="tabs">
        {(Object.keys(MODES) as Mode[]).map((m) => (
          <button
            key={m}
            className={`tab ${mode === m ? 'active' : ''}`}
            onClick={() => switchMode(m)}
          >
            {MODES[m].label}
          </button>
        ))}
      </nav>

      <div className={info.banner === 'warn' ? 'warn-banner' : 'ok-banner'}>
        <strong>{info.verdictLabel}</strong> — {info.bannerText}
      </div>

      <div className="flow">
        {info.flow.map((step, i) => (
          <span key={step} style={{ display: 'contents' }}>
            {i > 0 && <span className="flow-arrow">→</span>}
            <span className="flow-step">{step}</span>
          </span>
        ))}
      </div>

      <p className="muted" style={{ marginTop: 0, fontSize: 14 }}>
        {info.blurb}
      </p>

      <div className="grid">
        {/* ---------------- left: input ---------------- */}
        <section className="card">
          <h2>1 · Payload</h2>
          {usesEditor ? (
            <textarea
              className="payload"
              value={payloadText}
              onChange={(e) => setPayloadText(e.target.value)}
              spellCheck={false}
              aria-label="JSON payload"
            />
          ) : (
            <p className="muted" style={{ fontSize: 13.5 }}>
              This mode signs a fixed response served by{' '}
              <span className="mono">GET /api/data</span> on Express — the payload editor
              is not used. The interesting part is the{' '}
              <span className="mono">X-Response-Signature</span> header.
            </p>
          )}

          <div className="controls">
            <button className="btn" onClick={handleRun} disabled={loading}>
              {loading ? 'Signing…' : 'Sign & Send'}
            </button>
            <label className="check">
              <input
                type="checkbox"
                checked={tamper}
                onChange={(e) => setTamper(e.target.checked)}
              />
              {isRoundtrip ? 'Tamper request' : 'Simulate tamper (alter after signing)'}
            </label>
            {isRoundtrip && (
              <label className="check">
                <input
                  type="checkbox"
                  checked={tamperResponse}
                  onChange={(e) => setTamperResponse(e.target.checked)}
                />
                Tamper response
              </label>
            )}
          </div>

          {error && <div className="error-box">{error}</div>}

          <div className="muted" style={{ fontSize: 13, marginTop: 16 }}>
            Flow: {info.short}
            <br />
            Signatures travel in headers{' '}
            <span className="mono">
              {isRoundtrip ? 'X-Signature (request) + X-Response-Signature (response)' : 'X-Signature'}
            </span>
            , computed as <span className="mono">hex(HMAC-SHA256(secret, rawBody))</span>.
          </div>
        </section>

        {/* ---------------- right: result ---------------- */}
        <section className="card">
          <h2>2 · Verification result</h2>

          {!result && !loading && (
            <div className="result-empty">
              Run a request to see the signature and the server&apos;s verdict.
            </div>
          )}
          {loading && <div className="result-empty">Working…</div>}

          {result && (
            <>
              <HalfView half={result} />
              {result.responseHalf && <HalfView half={result.responseHalf} divided />}
            </>
          )}
        </section>
      </div>

      {/* ---------------- guidance ---------------- */}
      <h2 className="section-title">Which approach should I use in production?</h2>
      <p className="section-sub">
        Short answer: <strong>tab 4</strong> (or tab 2 if you only care about the
        request) — and honestly, for most browser apps you don&apos;t hand-roll HMAC
        request signing at all; use TLS plus a real auth mechanism (HttpOnly session
        cookie / JWT). HMAC request signing shines on <strong>server-to-server</strong>{' '}
        calls: webhooks, payment callbacks, signed API keys.
      </p>

      <div className="guide-grid">
        <div className="card guide-card">
          <span className="badge demo">DEMO ONLY</span>
          <h3>1 · Browser signs</h3>
          <p>
            The key must live in the browser for this to work — and everything in the
            browser belongs to the user. Great for learning, never for shipping.
          </p>
        </div>
        <div className="card guide-card">
          <span className="badge prod">PRODUCTION</span>
          <h3>2 · Server proxy signs</h3>
          <p>
            Secret stays server-side in <span className="mono">.env</span>, request is
            signed by a Next.js Route Handler, then forwarded. Copy this pattern for any
            outbound signed call from a frontend app.
          </p>
        </div>
        <div className="card guide-card">
          <span className="badge prod">PRODUCTION</span>
          <h3>3 · Response signing</h3>
          <p>
            Verify on the server edge before data reaches the browser. Useful for APIs
            consumed by untrusted intermediaries or cached at the edge.
          </p>
        </div>
        <div className="card guide-card">
          <span className="badge prod">PRODUCTION</span>
          <h3>4 · Round-trip — both hashed</h3>
          <p>
            Request <em>and</em> response integrity in a single call: the server only
            processes verified requests, and the caller only trusts verified responses.
            This is the complete pattern.
          </p>
        </div>
      </div>

      <div className="rules">
        <strong>Rules that make HMAC verification actually work:</strong>
        <ol>
          <li>
            Sign the <strong>exact raw bytes</strong> you transmit — never a
            re-serialized copy of the JSON. Key order or whitespace differences break
            verification.
          </li>
          <li>
            Compare signatures with a <strong>constant-time compare</strong> (
            <code>crypto.timingSafeEqual</code>), never <code>===</code>.
          </li>
          <li>
            Never expose the secret with <code>NEXT_PUBLIC_*</code> — anything in the
            client bundle is public.
          </li>
          <li>
            HMAC gives <strong>integrity + authenticity, not encryption</strong> — the
            payload is still readable. Always run this over TLS.
          </li>
          <li>
            Prevent replay attacks by signing a <code>timestamp</code> (and/or nonce)
            with the payload and rejecting old ones.
          </li>
        </ol>
      </div>

      <footer className="footer-note">
        Express API on <span className="mono">http://localhost:4000</span> · Next.js on{' '}
        <span className="mono">http://localhost:3000</span> · no database involved — the
        focus is purely how payloads get hashed and verified.
      </footer>
    </main>
  );
}
