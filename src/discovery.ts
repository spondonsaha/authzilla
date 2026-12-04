import YAML from 'yaml';
import { DiscoveryConfig } from './types';
import { safeJsonParse } from './utils';

export const DEFAULT_DISCOVERY_PATHS = [
  '/openapi.json',
  '/swagger.json',
  '/v3/api-docs',
];

export interface DiscoveredSpec {
  /** Probe path, for example "/openapi.json". */
  path: string;
  /** Absolute URL that returned the document. */
  url: string;
  document: Record<string, unknown>;
}

function specUrls(baseUrl: string, probePath: string): string[] {
  if (/^https?:\/\//i.test(probePath)) return [probePath];

  const base = new URL(baseUrl);
  if (!probePath.startsWith('/')) {
    const joined = baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`;
    return [new URL(probePath, joined).toString()];
  }

  const urls = new Set<string>([new URL(probePath, base.origin).toString()]);
  const prefix = base.pathname.replace(/\/$/, '');
  if (prefix) urls.add(new URL(`${prefix}${probePath}`, base.origin).toString());
  return [...urls];
}

function isOpenApiDocument(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const doc = value as Record<string, unknown>;
  const hasVersion = typeof doc.openapi === 'string' || typeof doc.swagger === 'string';
  return hasVersion && !!doc.paths && typeof doc.paths === 'object';
}

function parseDocument(text: string, contentType: string): unknown {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  if (contentType.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = safeJsonParse(trimmed);
    if (parsed !== undefined) return parsed;
  }
  try {
    return YAML.parse(trimmed);
  } catch {
    return undefined;
  }
}

async function probe(url: string, headers: Record<string, string>, timeoutMs: number): Promise<DiscoveredSpec | undefined> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        accept: 'application/json, application/yaml, text/yaml, */*',
        'user-agent': 'authzilla/0.1',
        ...headers,
      },
      signal: controller.signal,
      redirect: 'follow',
    });
    if (!response.ok) return undefined;
    const text = await response.text();
    const document = parseDocument(text, response.headers.get('content-type') ?? '');
    if (!isOpenApiDocument(document)) return undefined;
    return { path: new URL(url).pathname, url, document };
  } catch {
    return undefined;
  } finally {
    clearTimeout(timer);
  }
}

/** Probe common OpenAPI locations and return every valid document found. */
export async function discoverOpenApiSpecs(
  baseUrl: string,
  config?: Partial<DiscoveryConfig>,
): Promise<DiscoveredSpec[]> {
  const paths = config?.paths && config.paths.length > 0 ? config.paths : DEFAULT_DISCOVERY_PATHS;
  const headers = config?.headers ?? {};
  const timeoutMs = config?.timeoutMs ?? 5000;
  const results: DiscoveredSpec[] = [];
  const seenPaths = new Set<string>();
  const seenUrls = new Set<string>();

  for (const probePath of paths) {
    const normalized = probePath.trim();
    if (!normalized || seenPaths.has(normalized)) continue;
    seenPaths.add(normalized);
    for (const url of specUrls(baseUrl, normalized)) {
      if (seenUrls.has(url)) continue;
      seenUrls.add(url);
      const found = await probe(url, headers, timeoutMs);
      if (found) results.push({ ...found, path: normalized });
    }
  }

  return results;
}
