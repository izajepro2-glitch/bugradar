import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { GoogleGenAI } from '@google/genai';
import { safeFetch } from './ssrfGuard.js';
import { scanLinkedJsSecrets } from './jsSecretScanner.js';

dotenv.config();
const app = express();

app.set('trust proxy', 1);
app.use(cors({ origin: process.env.ALLOWED_ORIGIN || true }));
app.use(express.json({ limit: '1mb' }));
app.use(express.static('public'));

const MAX_HTML_BYTES = 2 * 1024 * 1024;
const TIMEOUT = 15000;

function createRateLimiter({ windowMs = 60_000, max = 8, cleanupIntervalMs = 60_000 } = {}) {
  const hits = new Map();

  const timer = setInterval(() => {
    const now = Date.now();
    for (const [ip, entry] of hits.entries()) {
      if (now > entry.resetAt) hits.delete(ip);
    }
  }, cleanupIntervalMs);

  timer.unref?.();

  return (req, res, next) => {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const entry = hits.get(ip);

    if (!entry || now > entry.resetAt) {
      hits.set(ip, { count: 1, resetAt: now + windowMs });
      return next();
    }

    if (entry.count >= max) {
      const retryAfterSec = Math.ceil((entry.resetAt - now) / 1000);
      res.set('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        error: `Demasiadas solicitudes. Intenta de nuevo en ${retryAfterSec}s.`,
      });
    }

    entry.count += 1;
    next();
  };
}

async function readHtmlWithLimit(res, maxBytes = MAX_HTML_BYTES) {
  const contentLength = Number(res.headers.get('content-length') || 0);
  if (contentLength > maxBytes) {
    try {
      await res.body?.cancel();
    } catch {
      // Ignorar
    }
    throw new Error('El HTML supera el límite permitido (2 MB).');
  }

  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error('El HTML supera el límite permitido (2 MB).');
    }
    return text;
  }

  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel('HTML limit exceeded');
        throw new Error('El HTML supera el límite permitido (2 MB).');
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignorar
    }
  }

  return Buffer.concat(chunks).toString('utf8');
}

const auditLimiter = createRateLimiter({ windowMs: 60_000, max: 8 });

async function tryGemini(prompt) {
  if (!process.env.GEMINI_API_KEY) throw new Error('Sin GEMINI_API_KEY');
  const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
  const res = await ai.models.generateContent({ model: 'gemini-2.5-flash', contents: prompt });
  return { provider: 'Gemini', text: res.text };
}

async function tryGroq(prompt) {
  if (!process.env.GROQ_API_KEY) throw new Error('Sin GROQ_API_KEY');
  const r = await fetch('https://api.groq.com/openai/v1/chat/completions', {
    method: 'POST',
    signal: AbortSignal.timeout(TIMEOUT),
    headers: { Authorization: `Bearer ${process.env.GROQ_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: 'llama-3.3-70b-versatile', messages: [{ role: 'user', content: prompt }] }),
  });
  if (!r.ok) throw new Error(`Groq ${r.status}`);
  const d = await r.json();
  return { provider: 'Groq', text: d.choices[0].message.content };
}

async function tryOpenRouter(prompt) {
  if (!process.env.OPENROUTER_API_KEY) throw new Error('Sin OPENROUTER_API_KEY');
  const r = await fetch('https://openrouter.ai/api/v1/chat/completions', {
    method: 'POST',
    signal: AbortSignal.timeout(TIMEOUT),
    headers: { Authorization: `Bearer ${process.env.OPENROUTER_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: 'mistralai/mistral-7b-instruct:free', messages: [{ role: 'user', content: prompt }] }),
  });
  if (!r.ok) throw new Error(`OpenRouter ${r.status}`);
  const d = await r.json();
  return { provider: 'OpenRouter', text: d.choices[0].message.content };
}

async function generateFixPrompt(targetUrl, isHttps, missingHeaders, findings) {
  const resumen = [
    `URL auditada: ${targetUrl}`,
    `HTTPS: ${isHttps ? 'Sí' : 'No'}`,
    `Cabeceras faltantes: ${missingHeaders.length ? missingHeaders.join(', ') : 'Ninguna'}`,
    `Hallazgos: ${findings.length ? findings.map((f) => `${f.rule} (${f.preview})`).join('; ') : 'Ninguno'}`,
  ].join('\n');

  const prompt = [
    'Genera un prompt corto y directo para pegar en otra IA y corregir estos problemas en una app web:',
    resumen,
  ].join('\n');

  for (const fn of [tryGemini, tryGroq, tryOpenRouter]) {
    try {
      const out = await fn(prompt);
      if (out?.text) return out.text;
    } catch {
      // Siguiente proveedor
    }
  }

  return `Audité ${targetUrl} (HTTPS: ${isHttps ? 'sí' : 'no'}). Faltan cabeceras: ${missingHeaders.join(', ') || 'ninguna'}. Hallazgos: ${findings.map((f) => `${f.rule} (${f.preview})`).join(', ') || 'ninguno'}. Mueve secretos al backend y agrega cabeceras seguras.`;
}

app.post('/api/audit', auditLimiter, async (req, res) => {
  const rawUrl = req.body?.url?.trim();
  if (!rawUrl) return res.status(400).json({ error: 'Debes enviar una URL.' });

  try {
    const pageRes = await safeFetch(rawUrl, { timeoutMs: 10000 });
    const finalUrl = pageRes.url || rawUrl;
    const isHttps = finalUrl.startsWith('https://');
    const html = await readHtmlWithLimit(pageRes, MAX_HTML_BYTES);

    const headers = Object.fromEntries(pageRes.headers.entries());
    const missingHeaders = ['x-content-type-options', 'x-frame-options', 'referrer-policy']
      .filter((h) => !headers[h]);

    const { findings: secretFindings, scannedScripts } = await scanLinkedJsSecrets(html, finalUrl, {
      maxScripts: 8,
      maxBytesPerScript: 1.5 * 1024 * 1024,
    });

    const findings = [
      ...(!isHttps ? [{ rule: 'Sin HTTPS', preview: finalUrl }] : []),
      ...missingHeaders.map((h) => ({ rule: 'Cabecera faltante', preview: h })),
      ...secretFindings,
    ];

    const fixPrompt = await generateFixPrompt(finalUrl, isHttps, missingHeaders, secretFindings);

    res.json({
      finalUrl,
      status: pageRes.status,
      isHttps,
      scannedScriptsCount: scannedScripts.length,
      findings,
      fixPrompt,
    });
  } catch (err) {
    res.status(400).json({ error: err.message || 'No se pudo auditar la URL.' });
  }
});

app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`BugRadar listo en http://localhost:${PORT}`));
