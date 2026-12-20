import { safeFetch } from './ssrfGuard.js';

const SECRET_RULES = [
  { name: 'Google API Key (Gemini/Maps)', regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
  { name: 'OpenAI Key', regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: 'GitHub Classic Token', regex: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g },
  { name: 'GitHub Fine-Grained Token', regex: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  { name: 'Stripe Secret/Restricted Key', regex: /\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b/g },
  { name: 'AWS Access Key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'Slack Token', regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { name: 'Private Key Block', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g },
];

function maskSecret(value) {
  if (value.length <= 8) return '***';
  return `${value.slice(0, 4)}...${value.slice(-4)}`;
}

export function extractScriptUrls(html, baseUrl) {
  const urls = new Set();
  const scriptTagRegex = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;

  let match;
  while ((match = scriptTagRegex.exec(html)) !== null) {
    try {
      const resolved = new URL(match[1], baseUrl);
      if (['http:', 'https:'].includes(resolved.protocol)) {
        urls.add(resolved.toString());
      }
    } catch {
      // Ignorar URLs inválidas
    }
  }

  return [...urls];
}

async function readTextWithLimit(res, maxBytes) {
  const contentLength = Number(res.headers.get('content-length') || 0);
  if (contentLength && contentLength > maxBytes) {
    try {
      await res.body?.cancel();
    } catch {
      // Ignorar
    }
    throw new Error(`Archivo excede el límite (${maxBytes} bytes).`);
  }

  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new Error('Archivo excede el límite de tamaño.');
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
        await reader.cancel('Script size limit exceeded');
        throw new Error(`Archivo excede el límite (${maxBytes} bytes).`);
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

export function scanTextForSecrets(text, source) {
  const findings = [];

  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    const seen = new Set();
    let match;

    while ((match = rule.regex.exec(text)) !== null) {
      const token = match[0];
      if (seen.has(token)) continue;
      seen.add(token);
      findings.push({ source, rule: rule.name, preview: maskSecret(token) });
    }
  }

  return findings;
}

export async function scanLinkedJsSecrets(html, pageUrl, options = {}) {
  const maxScripts = options.maxScripts ?? 8;
  const maxBytesPerScript = options.maxBytesPerScript ?? 1.5 * 1024 * 1024;

  const scriptUrls = extractScriptUrls(html, pageUrl).slice(0, maxScripts);
  const findings = [...scanTextForSecrets(html, `${pageUrl} (html)`)];
  const scannedScripts = [];

  for (const scriptUrl of scriptUrls) {
    try {
      const res = await safeFetch(scriptUrl, { timeoutMs: 8000 });
      if (!res.ok) {
        scannedScripts.push({ url: scriptUrl, status: res.status, skipped: true });
        continue;
      }

      const code = await readTextWithLimit(res, maxBytesPerScript);
      const scriptFindings = scanTextForSecrets(code, scriptUrl);
      findings.push(...scriptFindings);

      scannedScripts.push({
        url: scriptUrl,
        status: res.status,
        findingsCount: scriptFindings.length,
      });
    } catch (err) {
      scannedScripts.push({ url: scriptUrl, error: err.message, skipped: true });
    }
  }

  return { scannedScripts, findings };
}
