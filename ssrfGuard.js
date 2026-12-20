import dns from 'node:dns/promises';
import net from 'node:net';

function isPrivateOrReservedIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;

  const [a, b] = parts;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedIPv6(ip) {
  const normalized = ip.toLowerCase().split('%')[0];
  if (normalized === '::' || normalized === '::1') return true;
  if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
  if (/^fe[89ab][0-9a-f]:/.test(normalized)) return true;
  if (normalized.startsWith('ff')) return true;

  const mappedMatch = normalized.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mappedMatch) return isPrivateOrReservedIPv4(mappedMatch[1]);

  return false;
}

export function isBlockedIP(ip) {
  const version = net.isIP(ip);
  if (version === 4) return isPrivateOrReservedIPv4(ip);
  if (version === 6) return isPrivateOrReservedIPv6(ip);
  return true;
}

export async function assertSafeTargetUrl(rawUrl) {
  const url = new URL(rawUrl);

  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Solo se permiten URLs http o https.');
  }
  if (url.username || url.password) {
    throw new Error('No se permiten credenciales en la URL.');
  }

  const host = url.hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error('Host local o interno bloqueado.');
  }

  if (net.isIP(host)) {
    if (isBlockedIP(host)) {
      throw new Error(`IP bloqueada por política anti-SSRF: ${host}`);
    }
    return url;
  }

  const records = await dns.lookup(host, { all: true });
  if (!records.length) throw new Error('No se pudo resolver el dominio.');

  for (const { address } of records) {
    if (isBlockedIP(address)) {
      throw new Error(`El dominio resuelve a una IP privada/reservada (${address}).`);
    }
  }

  return url;
}

export async function safeFetch(rawUrl, options = {}, maxRedirects = 5) {
  let currentUrl = rawUrl;
  const timeoutMs = options.timeoutMs ?? 10000;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const validated = await assertSafeTargetUrl(currentUrl);

    const res = await fetch(validated.toString(), {
      ...options,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      if (!location) throw new Error(`Redirección ${res.status} sin Location.`);
      currentUrl = new URL(location, validated.toString()).toString();
      continue;
    }

    return res;
  }

  throw new Error(`Demasiadas redirecciones (límite: ${maxRedirects}).`);
}
