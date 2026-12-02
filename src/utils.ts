import { Scalar } from './types';

export function nowStamp(d: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-` +
    `${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`
  );
}

export function truncate(s: string, n: number): string {
  if (s.length <= n) return s;
  return `${s.slice(0, n)}… (${s.length - n} chars truncated)`;
}

export function safeJsonParse(text: string): unknown {
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

const SECRET_KEY = /(authorization|api[-_]?key|token|secret|cookie|password|session|credential)/i;

export function isSecretKey(key: string): boolean {
  return SECRET_KEY.test(key);
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) out[k] = isSecretKey(k) ? '<redacted>' : v;
  return out;
}

export function redactQuery(query: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(query)) out[k] = isSecretKey(k) ? '<redacted>' : v;
  return out;
}

export async function mapLimit<T, R>(
  items: T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const width = Math.max(1, Math.min(limit, items.length || 1));
  const workers = Array.from({ length: width }, async () => {
    while (true) {
      const i = cursor++;
      if (i >= items.length) return;
      results[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return results;
}

export function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function escapeKeepingGlobs(s: string): string {
  let out = '';
  for (const ch of s) {
    if (ch === '*') out += '\u0000';
    else out += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
  return out.replace(/\u0000\u0000/g, '\u0001').replace(/\u0000/g, '[^/]+').replace(/\u0001/g, '.*');
}

/**
 * Match an endpoint pattern against an endpoint key ("GET /pets/{petId}").
 * Supports exact keys, path-only patterns, a bare method, and `*` / `**` globs.
 */
export function matchEndpointKey(pattern: string, key: string): boolean {
  const norm = (s: string) => s.trim().replace(/\s+/g, ' ');
  const p = norm(pattern);
  const k = norm(key);
  if (!p) return false;
  if (p.toLowerCase() === k.toLowerCase()) return true;

  const patternHasMethod = /^[A-Za-z]+\s/.test(p);
  const keyPath = k.split(' ').slice(1).join(' ');

  if (!patternHasMethod) {
    if (p.toLowerCase() === keyPath.toLowerCase()) return true;
    return new RegExp(`^${escapeKeepingGlobs(p)}$`, 'i').test(keyPath);
  }

  if (!/[*/]/.test(p)) return false;
  return new RegExp(`^${escapeKeepingGlobs(p)}$`, 'i').test(k);
}

export function deepContainsScalar(node: unknown, value: Scalar): boolean {
  const target = String(value);
  if (node === null || node === undefined) return false;
  if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') {
    return String(node) === target;
  }
  if (Array.isArray(node)) return node.some(n => deepContainsScalar(n, value));
  if (typeof node === 'object') {
    return Object.values(node as Record<string, unknown>).some(n => deepContainsScalar(n, value));
  }
  return false;
}

/** Does the response body actually contain the resource id we asked for? */
export function bodyConfirmsValue(json: unknown, text: string, value: Scalar): boolean {
  if (json !== undefined && deepContainsScalar(json, value)) return true;
  const s = String(value);
  if (s.length >= 2) {
    const re = new RegExp(`(^|[^0-9A-Za-z])${escapeRegex(s)}([^0-9A-Za-z]|$)`);
    if (re.test(text)) return true;
  }
  return false;
}

export function stringifyValue(v: Scalar): string {
  return typeof v === 'string' ? v : String(v);
}

export function hasStringBody(text: string): boolean {
  const t = (text ?? '').trim();
  return t.length > 0 && t !== '{}' && t !== '[]' && t !== 'null' && t !== '""';
}

export function deepClone<T>(value: T): T {
  if (value === undefined) return value;
  return JSON.parse(JSON.stringify(value)) as T;
}
