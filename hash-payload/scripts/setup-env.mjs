// Creates .env from .env.example with a freshly generated random HMAC secret.
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const envPath = path.join(root, '.env');
const examplePath = path.join(root, '.env.example');

if (existsSync(envPath)) {
  console.log('.env already exists — leaving it untouched.');
  process.exit(0);
}

const secret = randomBytes(32).toString('hex');
const content = readFileSync(examplePath, 'utf8').replace(
  'change-me-generate-with-npm-run-setup',
  secret
);
writeFileSync(envPath, content);
console.log('Created .env with a new random HMAC_SECRET (32 random bytes, hex).');
