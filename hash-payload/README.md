# HMAC Payload Signing Playground

A learning project for **hashing request payloads with HMAC-SHA256**.

- **Frontend:** Next.js (App Router, TypeScript)
- **Backend:** Express
- **Database:** none — the whole focus is how payloads get signed, transmitted, and verified

## Quick start

```bash
npm install          # installs both workspaces + concurrently
npm run setup        # creates .env with a fresh random HMAC_SECRET
npm run dev          # starts Express (:4000) and Next.js (:3000)
```

Open **http://localhost:3000** — the playground has four tabs, one per signing
approach (tab 4 hashes **both directions** in a single round-trip). Each tab lets you
edit the JSON payload, hit **Sign & Send**, see the computed signature and raw signed
bytes, and flip the tamper switches to watch verification fail with a 401.

## What HMAC does here

```
signature = hex( HMAC-SHA256(secret, rawBody) )
```

The sender computes the signature over the **exact bytes it transmits** and puts it
in the `X-Signature` header. The receiver recomputes it over the bytes it *received*
and compares with a constant-time compare (`crypto.timingSafeEqual`). If anyone
changes even one character of the payload in transit, the signatures differ and the
request is rejected.

HMAC gives you **integrity + authenticity** (you know the payload wasn't changed, and
only someone with the secret could have signed it). It does **not** encrypt anything —
the payload is still readable. Keep TLS on top of it.

## The four modes (and what to use in production)

| Mode | Who signs | Where the secret lives | Verdict |
|------|-----------|------------------------|---------|
| 1 · Browser signs request | Browser (Web Crypto API) | Fetched by the browser from `/api/demo-key` | ❌ **Demo only** |
| 2 · Next.js proxy signs request | Next.js Route Handler → Express | Server-side `HMAC_SECRET` in `.env` | ✅ **Production** |
| 3 · Server signs response | Express → verified by Next.js | Server-side, both ends | ✅ **Production** |
| 4 · Round-trip — **both hashed** | Next.js signs request, Express signs response, Next.js verifies both ends | Server-side, both ends | ✅ **Production** |

Tabs 1–3 each demonstrate one direction in isolation. **Tab 4 is the complete
pattern**: one call where the request body carries `X-Signature` (verified by Express
before processing) *and* the response body carries `X-Response-Signature` (verified by
the Next.js route handler before it reaches the browser). Two independent tamper
switches let you break each direction separately.

### Production recommendation: mode 4 for full integrity, mode 2 for one-way (with a caveat)

For a browser app, **never put the HMAC secret in the browser**. There is no safe way
to do it — not with `NEXT_PUBLIC_*`, not by fetching it at runtime. Mode 2 keeps the
key in a server-side Route Handler that signs before forwarding.

The honest production caveat: for most browser-facing apps you don't need bespoke HMAC
request signing at all — **TLS + a real auth mechanism** (HttpOnly session cookie or
JWT) is the right tool. HMAC request signing is the standard pattern for
**server-to-server** calls: webhooks (Stripe, GitHub), payment callbacks, signed API
keys.

## Project structure

```
├── package.json              # npm workspaces + concurrently
├── .env.example              # HMAC_SECRET template (never committed: .env is gitignored)
├── scripts/setup-env.mjs     # generates .env with a random secret
├── server/                   # Express API (:4000)
│   └── src/
│       ├── index.js          # loads root .env, keeps raw body for verification, CORS
│       ├── hmac.js           # signRaw() / verifyRaw() (timing-safe)
│       └── routes.js         # /api/verify-request, /api/data, /api/demo-key
└── web/                      # Next.js (:3000)
    └── src/
        ├── lib/
        │   ├── hmac.ts       # server-side sign/verify (loads root .env)
        │   └── client-hmac.ts# Web Crypto HMAC for the browser demo mode
        └── app/
            ├── page.tsx      # the playground UI
            └── api/
                ├── proxy/route.ts       # mode 2: sign + forward (production pattern)
                ├── signed-data/route.ts # mode 3: fetch + verify signed response
                └── round-trip/route.ts  # mode 4: sign request + verify signed response
```

## API

### `POST /api/verify-request` (Express)
Body: raw JSON payload. Header: `X-Signature: <hex hmac>`.
Returns `200 { verified: true }` or `401 { verified: false, error }`.

### `POST /api/round-trip` (Express)
Both directions in one call: verifies the request's `X-Signature` (401
`{ requestVerified: false }` if bad), then responds with a signed body —
`requestVerified: true` plus an `X-Response-Signature` header.

### `GET /api/data` (Express)
Returns a sample payload plus an `X-Response-Signature` header.

### `GET /api/demo-key` (Express)
**Demo only.** Hands the HMAC key to the browser so mode 1 can run — which is exactly
the thing you must never do in production.

### `POST /api/proxy` (Next.js)
`{ payload, tamper? }` → signs server-side, forwards to Express, returns the signature
and the verification result.

### `GET /api/signed-data?tamper=1` (Next.js)
Fetches Express's signed response, verifies it server-side, returns
`{ verified, payload, signature }`.

### `POST /api/round-trip` (Next.js)
`{ payload, tamperRequest?, tamperResponse? }` → signs the request, forwards to
Express, then verifies Express's signed response. Returns two halves:
`request: { verified, signature, ... }` and `response: { verified, signature, ... }`.

## Try it with curl

```bash
SECRET=$(grep HMAC_SECRET .env | cut -d= -f2)
BODY='{"userId":"usr_1024","amount":250}'

# valid signature → 200
SIG=$(node -e "console.log(require('crypto').createHmac('sha256', process.argv[1]).update(process.argv[2]).digest('hex'))" "$SECRET" "$BODY")
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://localhost:4000/api/verify-request \
  -H "Content-Type: application/json" -H "X-Signature: $SIG" -d "$BODY"

# tampered body, same signature → 401
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://localhost:4000/api/verify-request \
  -H "Content-Type: application/json" -H "X-Signature: $SIG" \
  -d '{"userId":"usr_1024","amount":999999999}'

# round-trip: request verified AND response signed (note both headers)
curl -s -D - -o /dev/null -X POST http://localhost:4000/api/round-trip \
  -H "Content-Type: application/json" -H "X-Signature: $SIG" -d "$BODY" \
  | grep -iE "^HTTP|x-response-signature"

# round-trip via Next.js (verifies both halves server-side)
curl -s http://localhost:3000/api/round-trip -H "Content-Type: application/json" \
  -d '{"payload":{"amount":250},"tamperRequest":false,"tamperResponse":false}' | head -c 400; echo
```

## The rules (worth memorizing)

1. **Sign the exact raw bytes you transmit** — never a re-serialized copy. Key order,
   whitespace, or Unicode-escaping differences will break verification.
2. **Compare in constant time** — `crypto.timingSafeEqual`, never `===`.
3. **Never expose the secret** — no `NEXT_PUBLIC_*`, no runtime key fetch (mode 1 is
   deliberately wrong so you can see why).
4. **HMAC ≠ encryption** — it proves integrity/authenticity, it does not hide contents.
5. **Prevent replay** — include a `timestamp`/nonce in the signed payload and reject
   stale requests.
