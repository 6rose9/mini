import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cors from 'cors';
import { router } from './routes.js';

// Load the shared root .env (same file the Next.js side reads).
const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const envPath = path.join(rootDir, '.env');
if (fs.existsSync(envPath)) {
  process.loadEnvFile(envPath);
}

if (!process.env.HMAC_SECRET) {
  console.error(
    '\nMissing HMAC_SECRET.\nRun `npm run setup` in the project root to create a .env with a random secret.\n'
  );
  process.exit(1);
}

const app = express();
const PORT = process.env.PORT || 4000;

app.use(
  cors({
    origin: ['http://localhost:3000', 'http://127.0.0.1:3000'],
    allowedHeaders: ['Content-Type', 'X-Signature'],
    exposedHeaders: ['X-Response-Signature'],
  })
);

// Parse JSON but KEEP the raw bytes: the signature must be checked against
// exactly what was transmitted, not against a re-serialized object.
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

app.use(router);

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`Express API listening on http://localhost:${PORT}`);
});
