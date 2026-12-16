# OTP Email Service

A REST API built with Express that generates OTP codes, stores them in Redis, and sends them to a given email address for verification.

---

## How It Works

1. **Client** sends a `POST` request with an email address to `/api/otp/send`.
2. **Server** generates a random 6-digit OTP and stores it in **Redis** with a 5-minute TTL (auto-expires).
3. **Server** sends the OTP to the email via **Nodemailer** (SMTP).
4. **Client** receives the OTP from their email and sends it to `/api/otp/verify` along with the email.
5. **Server** checks the OTP against the Redis record:
   - ✅ Match → OTP is deleted from Redis, verification succeeds.
   - ❌ Wrong → attempt counter increments (max 5 attempts, then OTP is invalidated).
   - ⏰ Expired → Redis auto-deleted the key via TTL, verification fails.

---

## Project Structure

```
mini-project/
├── .env.example          # Environment variable template
├── .gitignore
├── package.json
├── README.md
└── src/
    ├── index.js                          # Entry point — starts Express server
    ├── routes/
    │   └── otpRoutes.js                  # API route handlers
    └── services/
        ├── otpService.js                 # OTP generation & verification (Redis)
        └── emailService.js               # Email sending (Nodemailer)
```

---

## Prerequisites

- **Node.js** (v18+)
- **Redis** — running locally or via Docker

Start Redis:

```bash
# Docker (recommended)
docker run -d -p 6379:6379 redis

# Or install locally on macOS
brew install redis && brew services start redis
```

---

## Setup & Run

### 1. Install dependencies

```bash
npm install
```

### 2. Configure environment variables

```bash
cp .env.example .env
```

Edit `.env` with your credentials:

```env
PORT=3000

# SMTP — use a Gmail App Password, not your real password
# Get one at: https://myaccount.google.com/apppasswords
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your-email@gmail.com
SMTP_PASS=your-app-password

# Redis (defaults work for local Docker)
REDIS_HOST=127.0.0.1
REDIS_PORT=6379
REDIS_PASSWORD=

# OTP settings
OTP_LENGTH=6
OTP_EXPIRY_MINUTES=5
```

### 3. Start the server

```bash
# Development (auto-restart on file changes)
npm run dev

# Production
npm start
```

You should see:

```
Server running on http://localhost:3000
```

---

## API Usage

### Send OTP

```
POST /api/otp/send
Content-Type: application/json
```

```bash
curl -X POST http://localhost:3000/api/otp/send \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com"}'
```

**Response:**
```json
{ "message": "OTP sent successfully", "email": "user@example.com" }
```

### Verify OTP

```
POST /api/otp/verify
Content-Type: application/json
```

```bash
curl -X POST http://localhost:3000/api/otp/verify \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com", "otp": "123456"}'
```

**Success:**
```json
{ "message": "OTP verified successfully" }
```

**Failure:**
```json
{ "error": "Invalid OTP" }
```

---

## Configuration Reference

| Variable             | Default    | Description                         |
|----------------------|------------|-------------------------------------|
| `PORT`               | `3000`     | Server port                         |
| `SMTP_HOST`          | —          | SMTP server host                    |
| `SMTP_PORT`          | `587`      | SMTP server port                    |
| `SMTP_USER`          | —          | SMTP username / email               |
| `SMTP_PASS`          | —          | SMTP password / app password        |
| `REDIS_HOST`         | `127.0.0.1`| Redis host                          |
| `REDIS_PORT`         | `6379`     | Redis port                          |
| `REDIS_PASSWORD`     | *(empty)*  | Redis password (if auth enabled)    |
| `OTP_LENGTH`         | `6`        | Number of digits in the OTP         |
| `OTP_EXPIRY_MINUTES` | `5`        | Minutes before the OTP expires      |

---

## Error Handling

| Scenario                          | Response                                  |
|-----------------------------------|-------------------------------------------|
| Missing `email` or `otp`          | `400` — "Email and OTP are required"      |
| No OTP stored / expired           | `400` — "No OTP requested or OTP expired" |
| Wrong OTP                         | `400` — "Invalid OTP"                     |
| More than 5 failed attempts       | `400` — "Too many attempts..."            |
| SMTP or Redis failure             | `500` — "Failed to send/verify OTP"       |
