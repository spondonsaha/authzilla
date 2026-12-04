import { readFileSync } from 'node:fs';
import path from 'node:path';
import { EndpointSpec, ImportConfig, ObservedEvent, ParamSpec, ScanConfig, Scalar } from './types';
import { safeJsonParse } from './utils';

export interface ImportResult {
  endpoints: EndpointSpec[];
  events: ObservedEvent[];
  inputs: Record<string, Scalar>;
}

const SENSITIVE_HEADER =
  /^(authorization|cookie|set-cookie|host|content-length|content-type|user-agent|accept|accept-encoding|connection|proxy-authorization)$/i;

function emptyResult(): ImportResult {
  return { endpoints: [], events: [], inputs: {} };
}

function readJson(file: string): any {
  let raw: string;
  try {
    raw = readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
  } catch {
    throw new Error(`Cannot read import file: ${file}`);
  }
  try {
    return JSON.parse(raw);
  } catch (error) {
    throw new Error(`Invalid JSON in import file (${file}): ${(error as Error).message}`);
  }
}

function stripBasePath(pathname: string, baseUrl: string): string {
  try {
    const base = new URL(baseUrl).pathname.replace(/\/$/, '');
    if (base && (pathname === base || pathname.startsWith(`${base}/`))) {
      return pathname.slice(base.length) || '/';
    }
  } catch {
    // ignore malformed baseUrl
  }
  return pathname;
}

function scalarFrom(raw: unknown): Scalar | undefined {
  if (typeof raw === 'string' || typeof raw === 'number' || typeof raw === 'boolean') return raw;
  return undefined;
}

function templateSegment(
  segment: string,
  inputs: Record<string, Scalar>,
  counters: Map<string, number>,
): string {
  const postman = /^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$/.exec(segment);
  if (postman) return `{${postman[1]}}`;
  const colon = /^:([A-Za-z_][A-Za-z0-9_]*)$/.exec(segment);
  if (colon) return `{${colon[1]}}`;
  const graphql = /^\{([A-Za-z_][A-Za-z0-9_]*)\}$/.exec(segment);
  if (graphql) return `{${graphql[1]}}`;

  const idLike = /^[0-9]+$/.test(segment) || /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(segment);
  if (!idLike) return segment;

  const count = (counters.get('id') ?? 0) + 1;
  counters.set('id', count);
  const name = count === 1 ? 'id' : `id${count}`;
  if (!(name in inputs)) inputs[name] = scalarFrom(segment) ?? segment;
  return `{${name}}`;
}

function pathFromUrl(raw: string): { pathname: string; query: URLSearchParams } {
  if (/^https?:\/\//i.test(raw)) {
    try {
      const parsed = new URL(raw);
      return { pathname: parsed.pathname || '/', query: parsed.searchParams };
    } catch {
      // fall through to the path-only parser
    }
  }

  const candidate = raw
    .replace(/^\{\{[^}]+\}\}/, '')
    .replace(/^[^/]*?(?=\/)/, '')
    .replace(/^\/{2,}/, '/');
  const withSlash = candidate.startsWith('/') ? candidate : `/${candidate}`;
  const [pathPart, query = ''] = withSlash.split('?');
  return {
    pathname: pathPart || '/',
    query: new URLSearchParams(query),
  };
}

function normalizeEndpoint(
  baseUrl: string,
  method: string,
  rawUrl: string,
  body: unknown,
  contentType: string | undefined,
  headers: Record<string, string>,
  inputs: Record<string, Scalar>,
): EndpointSpec | undefined {
  const httpMethod = method.trim().toLowerCase();
  if (!/^(get|post|put|patch|delete|head|options)$/.test(httpMethod)) return undefined;

  const { pathname, query } = pathFromUrl(rawUrl);
  const stripped = stripBasePath(pathname, baseUrl);
  const counters = new Map<string, number>();
  const pathTemplate =
    stripped
      .split('/')
      .map(segment => (segment ? templateSegment(segment, inputs, counters) : segment))
      .join('/') || '/';

  const pathParams: ParamSpec[] = [];
  for (const match of pathTemplate.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g)) {
    pathParams.push({
      name: match[1],
      in: 'path',
      required: true,
      example: inputs[match[1]],
    });
  }

  const queryParams: ParamSpec[] = [];
  query.forEach((value, name) => {
    if (!(name in inputs)) inputs[name] = value;
    queryParams.push({ name, in: 'query', required: false, example: value });
  });

  const headerParams: ParamSpec[] = [];
  for (const [name, value] of Object.entries(headers)) {
    if (SENSITIVE_HEADER.test(name)) continue;
    headerParams.push({ name, in: 'header', required: false, example: value });
  }

  return {
    key: `${httpMethod.toUpperCase()} ${pathTemplate}`,
    method: httpMethod as EndpointSpec['method'],
    pathTemplate,
    summary: 'Imported from observed traffic',
    pathParams,
    queryParams,
    headerParams,
    bodyContentType: contentType,
    bodyExample: body,
    security: undefined,
  };
}

function headerMap(raw: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (Array.isArray(raw)) {
    for (const entry of raw) {
      if (!entry || typeof entry !== 'object') continue;
      const record = entry as Record<string, unknown>;
      if (typeof record.name === 'string') {
        out[record.name] = typeof record.value === 'string' ? record.value : String(record.value ?? '');
      }
    }
    return out;
  }
  if (raw && typeof raw === 'object') {
    for (const [name, value] of Object.entries(raw as Record<string, unknown>)) {
      if (typeof value === 'string') out[name] = value;
    }
  }
  return out;
}

function bodyFromHar(postData: any): { body?: unknown; contentType?: string } {
  if (!postData || typeof postData !== 'object') return {};
  const contentType = typeof postData.mimeType === 'string' ? postData.mimeType : undefined;
  if (typeof postData.text === 'string') {
    const parsed = safeJsonParse(postData.text);
    return { body: parsed !== undefined ? parsed : postData.text, contentType };
  }
  if (Array.isArray(postData.params)) {
    const body: Record<string, unknown> = {};
    for (const entry of postData.params) {
      if (entry && typeof entry.name === 'string') body[entry.name] = entry.value;
    }
    return { body, contentType };
  }
  return { contentType };
}

function addEndpoint(result: ImportResult, endpoint: EndpointSpec): void {
  if (result.endpoints.some(existing => existing.key === endpoint.key)) return;
  result.endpoints.push(endpoint);
}

export function importHar(file: string, baseUrl: string, role: string): ImportResult {
  const payload = readJson(file);
  const entries = payload?.log?.entries;
  if (!Array.isArray(entries)) {
    throw new Error(`HAR import needs log.entries in ${file}`);
  }

  const result = emptyResult();
  for (const entry of entries) {
    if (!entry || typeof entry !== 'object') continue;
    const request = entry.request;
    const response = entry.response;
    if (!request || typeof request !== 'object' || typeof request.url !== 'string') continue;

    const headers = headerMap(request.headers);
    const post = bodyFromHar(request.postData);
    const contentType =
      post.contentType ??
      Object.entries(headers).find(([name]) => name.toLowerCase() === 'content-type')?.[1];
    const endpoint = normalizeEndpoint(
      baseUrl,
      typeof request.method === 'string' ? request.method : 'GET',
      request.url,
      post.body,
      contentType,
      headers,
      result.inputs,
    );
    if (!endpoint) continue;
    addEndpoint(result, endpoint);

    const status = typeof response?.status === 'number' ? response.status : undefined;
    if (status !== undefined) {
      const { pathname } = pathFromUrl(request.url);
      result.events.push({
        role,
        method: endpoint.method.toUpperCase(),
        path: stripBasePath(pathname, baseUrl),
        status,
      });
    }
  }

  result.endpoints.sort((a, b) => a.key.localeCompare(b.key));
  return result;
}

function addPostmanVariables(value: unknown, inputs: Record<string, Scalar>): void {
  if (!Array.isArray(value)) return;
  for (const entry of value) {
    if (!entry || typeof entry !== 'object') continue;
    const record = entry as Record<string, unknown>;
    if (typeof record.key !== 'string') continue;
    const scalar = scalarFrom(record.value);
    if (scalar !== undefined && !(record.key in inputs)) inputs[record.key] = scalar;
  }
}

function postmanUrl(raw: any): string {
  if (typeof raw === 'string') return raw;
  if (!raw || typeof raw !== 'object') return '';
  if (typeof raw.raw === 'string') return raw.raw;
  const host = Array.isArray(raw.host) ? raw.host.join('.') : raw.host;
  const segments = Array.isArray(raw.path) ? raw.path.join('/') : raw.path;
  const prefix = typeof host === 'string' && host ? `https://${host}` : '';
  return `${prefix}/${String(segments ?? '').replace(/^\//, '')}`;
}

function postmanBody(body: any): { body?: unknown; contentType?: string } {
  if (!body || typeof body !== 'object') return {};
  if (body.mode === 'raw' && typeof body.raw === 'string') {
    const parsed = safeJsonParse(body.raw);
    return {
      body: parsed !== undefined ? parsed : body.raw,
      contentType: 'application/json',
    };
  }
  if (body.mode === 'urlencoded' && Array.isArray(body.urlencoded)) {
    const out: Record<string, unknown> = {};
    for (const entry of body.urlencoded) {
      if (entry && typeof entry.key === 'string') out[entry.key] = entry.value;
    }
    return { body: out, contentType: 'application/x-www-form-urlencoded' };
  }
  if (body.mode === 'formdata' && Array.isArray(body.formdata)) {
    const out: Record<string, unknown> = {};
    for (const entry of body.formdata) {
      if (entry && typeof entry.key === 'string') out[entry.key] = entry.value;
    }
    return { body: out, contentType: 'multipart/form-data' };
  }
  return {};
}

function walkPostmanItems(
  items: unknown,
  baseUrl: string,
  role: string,
  inputs: Record<string, Scalar>,
  result: ImportResult,
): void {
  if (!Array.isArray(items)) return;
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const record = item as Record<string, unknown>;
    if (Array.isArray(record.item)) {
      walkPostmanItems(record.item, baseUrl, role, inputs, result);
      continue;
    }
    const request = record.request;
    if (!request || typeof request !== 'object') continue;
    const req = request as Record<string, unknown>;
    addPostmanVariables((req.url as any)?.variable, inputs);
    const headers = headerMap(req.header);
    const body = postmanBody(req.body);
    const contentType =
      body.contentType ??
      Object.entries(headers).find(([name]) => name.toLowerCase() === 'content-type')?.[1];
    const endpoint = normalizeEndpoint(
      baseUrl,
      typeof req.method === 'string' ? req.method : 'GET',
      postmanUrl(req.url),
      body.body,
      contentType,
      headers,
      inputs,
    );
    if (!endpoint) continue;
    addEndpoint(result, endpoint);

    const responses = Array.isArray(record.response) ? record.response : [];
    const first = responses[0];
    const status =
      first && typeof first === 'object' && typeof (first as Record<string, unknown>).code === 'number'
        ? ((first as Record<string, unknown>).code as number)
        : undefined;
    if (status !== undefined) {
      const { pathname } = pathFromUrl(postmanUrl(req.url));
      result.events.push({
        role,
        method: endpoint.method.toUpperCase(),
        path: stripBasePath(pathname, baseUrl),
        status,
      });
    }
  }
}

export function importPostman(file: string, baseUrl: string, role: string): ImportResult {
  const payload = readJson(file);
  const result = emptyResult();
  addPostmanVariables(payload?.variable, result.inputs);
  walkPostmanItems(payload?.item, baseUrl, role, result.inputs, result);
  result.endpoints.sort((a, b) => a.key.localeCompare(b.key));
  return result;
}

export function loadImport(
  entry: ImportConfig,
  configDir: string,
  baseUrl: string,
  defaultRole: string,
): ImportResult {
  const file = path.resolve(configDir, entry.path);
  const role = entry.role ?? defaultRole;
  return entry.type === 'har'
    ? importHar(file, baseUrl, role)
    : importPostman(file, baseUrl, role);
}

export function loadImports(config: ScanConfig, configDir: string): ImportResult {
  const entries = config.target.imports ?? [];
  if (entries.length === 0) return emptyResult();
  const defaultRole = Object.keys(config.roles)[0] ?? 'imported';
  const merged = emptyResult();
  for (const entry of entries) {
    const imported = loadImport(entry, configDir, config.target.baseUrl, defaultRole);
    for (const endpoint of imported.endpoints) addEndpoint(merged, endpoint);
    merged.events.push(...imported.events);
    for (const [name, value] of Object.entries(imported.inputs)) {
      if (!(name in merged.inputs)) merged.inputs[name] = value;
    }
  }
  merged.endpoints.sort((a, b) => a.key.localeCompare(b.key));
  return merged;
}
