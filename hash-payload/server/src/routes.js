import { Router } from 'express';
import { signRaw, verifyRaw } from './hmac.js';

export const router = Router();

function secret() {
  const s = process.env.HMAC_SECRET;
  if (!s) {
    throw new Error('HMAC_SECRET is not set — run `npm run setup` at the project root.');
  }
  return s;
}

/**
 * POST /api/verify-request
 * Body: the raw JSON payload.
 * Header: X-Signature = hex HMAC-SHA256 of the raw body.
 *
 * Verifies integrity + authenticity of the payload it actually received —
 * a tampered body no longer matches the signature and is rejected with 401.
 */
router.post('/api/verify-request', (req, res) => {
  const signature = req.get('X-Signature');

  if (!signature) {
    return res.status(401).json({
      verified: false,
      error: 'Missing X-Signature header.',
    });
  }

  if (!req.rawBody || req.rawBody.length === 0) {
    return res.status(400).json({
      verified: false,
      error: 'Empty body — nothing to verify.',
    });
  }

  const raw = req.rawBody.toString('utf8');
  const ok = verifyRaw(raw, signature, secret());

  if (!ok) {
    return res.status(401).json({
      verified: false,
      error: 'Signature mismatch: the payload was altered after signing (or the key differs).',
      receivedPayload: req.body,
    });
  }

  return res.status(200).json({
    verified: true,
    receivedPayload: req.body,
    signedBytes: raw.length,
  });
});

/**
 * POST /api/round-trip — BOTH directions hashed.
 *
 * 1. Verifies the incoming request signature (X-Signature over the raw body).
 * 2. If valid, builds a response payload and signs it too — the signature
 *    travels back in X-Response-Signature so the caller can verify the
 *    response bytes were not modified in transit either.
 *
 * One call, two integrity checks: request AND response.
 */
router.post('/api/round-trip', (req, res) => {
  const signature = req.get('X-Signature');

  if (!signature) {
    return res.status(401).json({
      requestVerified: false,
      error: 'Missing X-Signature header.',
    });
  }

  if (!req.rawBody || req.rawBody.length === 0) {
    return res.status(400).json({
      requestVerified: false,
      error: 'Empty body — nothing to verify.',
    });
  }

  const raw = req.rawBody.toString('utf8');
  if (!verifyRaw(raw, signature, secret())) {
    return res.status(401).json({
      requestVerified: false,
      error: 'Request signature mismatch: the payload was altered after signing (or the key differs).',
      receivedPayload: req.body,
    });
  }

  // Request is authentic — build and sign the response.
  const payload = {
    requestVerified: true,
    echo: req.body,
    processedAt: new Date().toISOString(),
  };
  const responseRaw = JSON.stringify(payload);
  res.set('X-Response-Signature', signRaw(responseRaw, secret()));
  return res.status(200).json(payload);
});

/**
 * GET /api/data
 * Signs its response so the caller can verify it came from us and was not
 * modified in transit. Signature travels in the X-Response-Signature header.
 */
router.get('/api/data', (_req, res) => {
  const payload = {
    message: 'Hello from Express',
    items: ['alpha', 'beta', 'gamma'],
    signedAt: new Date().toISOString(),
  };

  // Sign the exact bytes we are about to write to the wire.
  const raw = JSON.stringify(payload);
  res.set('X-Response-Signature', signRaw(raw, secret()));
  res.json(payload);
});

/**
 * GET /api/demo-key — DEMO ONLY.
 *
 * This endpoint exists so the "Browser signs requests" learning mode can run.
 * Handing the HMAC key to a browser means anyone can read it; that is exactly
 * why production apps must never do this. See the README.
 */
router.get('/api/demo-key', (_req, res) => {
  res.json({
    key: secret(),
    warning:
      'DEMO ONLY — this key is visible to anyone with a browser. Never expose an HMAC secret to browser code in production.',
  });
});

router.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});
