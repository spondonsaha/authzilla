import path from 'node:path';
import { EndpointSpec, HttpMethod, ParamSpec } from './types';

/* eslint-disable @typescript-eslint/no-var-requires */
const SwaggerParser = require('@apidevtools/swagger-parser');

const METHODS: HttpMethod[] = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];

export async function loadBundledSpec(source: string): Promise<any> {
  const isUrl = /^https?:\/\//i.test(source);
  const target = isUrl ? source : path.resolve(source);
  return SwaggerParser.bundle(target);
}

function getByPointer(doc: any, ref: string): any {
  if (!ref.startsWith('#/')) throw new Error(`Unsupported $ref: ${ref}`);
  const parts = ref
    .slice(2)
    .split('/')
    .map(p => decodeURIComponent(p.replace(/~1/g, '/').replace(/~0/g, '~')));
  let cur = doc;
  for (const part of parts) {
    if (cur == null) return undefined;
    cur = cur[part];
  }
  return cur;
}

function deref(node: any, doc: any, seen: Set<string> = new Set()): any {
  if (!node || typeof node !== 'object' || Array.isArray(node)) return node;
  if (typeof node.$ref !== 'string') return node;
  if (seen.has(node.$ref)) return {};
  const target = getByPointer(doc, node.$ref);
  if (!target) throw new Error(`Unresolved $ref: ${node.$ref}`);
  const next = new Set(seen);
  next.add(node.$ref);
  const resolved = deref(target, doc, next);
  if (Array.isArray(resolved)) return resolved;
  const rest: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node)) {
    if (k !== '$ref') rest[k] = v;
  }
  return { ...(resolved && typeof resolved === 'object' ? resolved : {}), ...rest };
}

function sampleObject(schema: any, doc: any, depth: number, seen: Set<string>): Record<string, unknown> {
  const props = schema.properties || {};
  const out: Record<string, unknown> = {};
  for (const [key, sub] of Object.entries(props)) {
    out[key] = sampleFromSchema(deref(sub, doc), doc, depth + 1, seen);
  }
  return out;
}

/** Build a plausible request value from a JSON Schema. */
export function sampleFromSchema(schema: any, doc: any, depth = 0, seen: Set<string> = new Set()): unknown {
  if (!schema || typeof schema !== 'object' || depth > 8) return null;

  if (typeof schema.$ref === 'string') {
    if (seen.has(schema.$ref)) return null;
    const next = new Set(seen);
    next.add(schema.$ref);
    return sampleFromSchema(deref(schema, doc), doc, depth + 1, next);
  }
  if (schema.example !== undefined) return schema.example;
  if (schema.default !== undefined) return schema.default;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return schema.enum[0];

  if (Array.isArray(schema.allOf)) {
    const merged: any = { type: 'object', properties: {}, required: [] as string[] };
    for (const sub of schema.allOf) {
      const r = deref(sub, doc);
      if (r && typeof r === 'object') {
        if (r.properties) Object.assign(merged.properties, r.properties);
        if (Array.isArray(r.required)) merged.required.push(...r.required);
      }
    }
    if (Object.keys(merged.properties).length > 0) return sampleObject(merged, doc, depth, seen);
    return sampleFromSchema(deref(schema.allOf[0], doc), doc, depth + 1, seen);
  }

  if (Array.isArray(schema.oneOf) || Array.isArray(schema.anyOf)) {
    const pick = (schema.oneOf || schema.anyOf)[0];
    return sampleFromSchema(deref(pick, doc), doc, depth + 1, seen);
  }

  if (schema.type === 'array' || schema.items) {
    const item = sampleFromSchema(deref(schema.items || {}, doc), doc, depth + 1, seen);
    return item === null || item === undefined ? [] : [item];
  }

  if (schema.type === 'object' || schema.properties) {
    return sampleObject(schema, doc, depth, seen);
  }

  switch (schema.type) {
    case 'string': {
      switch (schema.format) {
        case 'email':
          return 'user@example.com';
        case 'uuid':
          return '00000000-0000-4000-8000-000000000000';
        case 'date-time':
          return '2026-01-01T00:00:00Z';
        case 'date':
          return '2026-01-01';
        case 'uri':
        case 'url':
          return 'https://example.com';
        default:
          return 'string';
      }
    }
    case 'integer':
    case 'number':
      return 0;
    case 'boolean':
      return true;
    default:
      return null;
  }
}

function collectParams(pathLevel: any[], opLevel: any[], doc: any): ParamSpec[] {
  const merged = new Map<string, any>();
  for (const raw of [...pathLevel, ...opLevel]) {
    const p = deref(raw, doc);
    if (!p || !p.name) continue;
    merged.set(`${p.in}:${p.name}`, p);
  }

  const out: ParamSpec[] = [];
  for (const p of merged.values()) {
    if (p.in !== 'path' && p.in !== 'query' && p.in !== 'header') continue;
    let example = p.example;
    if (example === undefined && p.schema) example = sampleFromSchema(p.schema, doc);
    out.push({
      name: p.name,
      in: p.in,
      required: p.in === 'path' ? true : !!p.required,
      example,
    });
  }
  return out;
}

function extractBody(op: any, doc: any): { contentType?: string; example?: unknown } {
  if (!op.requestBody) return {};
  const resolved = deref(op.requestBody, doc);
  const content = resolved?.content;
  if (!content || typeof content !== 'object') return {};

  const types = Object.keys(content);
  const ct = types.find(t => t.toLowerCase().includes('json')) ?? types[0];
  if (!ct) return {};

  const media = content[ct];
  let example = media?.example;
  if (example === undefined && media?.examples && typeof media.examples === 'object') {
    const first = Object.values(media.examples)[0] as any;
    example = first?.value;
  }
  if (example === undefined && media?.schema) example = sampleFromSchema(media.schema, doc);
  return { contentType: ct, example };
}

export function extractEndpoints(doc: any): EndpointSpec[] {
  const paths = doc?.paths;
  if (!paths || typeof paths !== 'object') return [];

  const endpoints: EndpointSpec[] = [];
  for (const [pathTemplate, rawItem] of Object.entries<any>(paths)) {
    if (!rawItem || typeof rawItem !== 'object') continue;
    const item = deref(rawItem, doc);
    const pathParams = Array.isArray(item.parameters) ? item.parameters : [];

    for (const method of METHODS) {
      const op = item[method];
      if (!op || typeof op !== 'object') continue;

      const opParams = Array.isArray(op.parameters) ? op.parameters : [];
      const params = collectParams(pathParams, opParams, doc);
      const body = extractBody(op, doc);

      endpoints.push({
        key: `${method.toUpperCase()} ${pathTemplate}`,
        method,
        pathTemplate,
        operationId: typeof op.operationId === 'string' ? op.operationId : undefined,
        summary: typeof op.summary === 'string' ? op.summary : undefined,
        pathParams: params.filter(p => p.in === 'path'),
        queryParams: params.filter(p => p.in === 'query'),
        headerParams: params.filter(p => p.in === 'header'),
        bodyContentType: body.contentType,
        bodyExample: body.example,
        security: op.security ?? doc.security,
      });
    }
  }

  endpoints.sort((a, b) => a.key.localeCompare(b.key));
  return endpoints;
}
