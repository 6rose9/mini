const crypto = require("crypto");
const Redis = require("ioredis");

const OTP_EXPIRY_MS = (parseInt(process.env.OTP_EXPIRY_MINUTES) || 5) * 60 * 1000;
const OTP_LENGTH = parseInt(process.env.OTP_LENGTH) || 6;

const redis = new Redis({
  host: process.env.REDIS_HOST || "127.0.0.1",
  port: parseInt(process.env.REDIS_PORT) || 6379,
  password: process.env.REDIS_PASSWORD || undefined,
});

redis.on("error", (err) => {
  console.error("Redis connection error:", err.message);
});

const MAX_ATTEMPTS = 5;

async function generateOtp(email) {
  const otp = crypto
    .randomInt(0, 10 ** OTP_LENGTH)
    .toString()
    .padStart(OTP_LENGTH, "0");

  const key = `otp:${email}`;
  await redis.set(
    key,
    JSON.stringify({ otp, attempts: 0 }),
    "PX",
    OTP_EXPIRY_MS
  );

  return otp;
}

async function verifyOtp(email, otp) {
  const key = `otp:${email}`;
  const raw = await redis.get(key);

  if (!raw) {
    return { valid: false, reason: "No OTP requested or OTP expired" };
  }

  const record = JSON.parse(raw);

  if (record.attempts >= MAX_ATTEMPTS) {
    await redis.del(key);
    return { valid: false, reason: "Too many attempts. Please request a new OTP" };
  }

  record.attempts += 1;
  await redis.set(key, JSON.stringify(record), "PX", OTP_EXPIRY_MS);

  if (record.otp !== otp) {
    return { valid: false, reason: "Invalid OTP" };
  }

  await redis.del(key);
  return { valid: true };
}

module.exports = { generateOtp, verifyOtp, redis };
