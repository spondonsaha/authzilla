import { JSONPath } from 'jsonpath-plus';
import { EndpointSpec, ExtractRule, Scalar } from './types';
import { matchEndpointKey, stringifyValue } from './utils';

const VAR_REF = /\{\{\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*\}\}/g;

export function interpolateString(input: string, vars: Record<string, Scalar>): string {
  return input.replace(VAR_REF, (match, name: string) =>
    name in vars ? stringifyValue(vars[name]) : match,
  );
}

export function interpolateDeep<T>(value: T, vars: Record<string, Scalar>): T {
  if (typeof value === 'string') return interpolateString(value, vars) as unknown as T;
  if (Array.isArray(value)) return value.map(v => interpolateDeep(v, vars)) as unknown as T;
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = interpolateDeep(v, vars);
    }
    return out as T;
  }
  return value;
}

/** Replace `{param}` placeholders in a path template, reporting missing values. */
export function fillPath(
  template: string,
  vars: Record<string, Scalar>,
): { path: string; missing: string[] } {
  const missing: string[] = [];
  const path = template.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (match, name: string) => {
    if (name in vars && vars[name] !== undefined && vars[name] !== '') {
      return encodeURIComponent(stringifyValue(vars[name]));
    }
    missing.push(name);
    return match;
  });
  return { path, missing };
}

function scanRefs(value: unknown, refs: Set<string>): void {
  if (typeof value === 'string') {
    for (const m of value.matchAll(VAR_REF)) refs.add(m[1]);
    return;
  }
  if (Array.isArray(value)) {
    for (const v of value) scanRefs(v, refs);
    return;
  }
  if (value && typeof value === 'object') {
    for (const v of Object.values(value as Record<string, unknown>)) scanRefs(v, refs);
  }
}

/** Every variable an endpoint depends on (path params and {{var}} references). */
export function collectVarRefs(
  endpoint: EndpointSpec,
  overrideBody?: unknown,
  overrideQuery?: Record<string, Scalar>,
  overridePath?: Record<string, Scalar>,
): Set<string> {
  const refs = new Set<string>();
  for (const p of endpoint.pathParams) refs.add(p.name);
  scanRefs(endpoint.queryParams.map(p => p.example), refs);
  scanRefs(overrideQuery ?? {}, refs);
  scanRefs(overrideBody ?? endpoint.bodyExample, refs);
  scanRefs(overridePath ?? {}, refs);
  return refs;
}

function ruleMatchesEndpoint(rule: ExtractRule, endpoint: EndpointSpec): boolean {
  if (rule.endpoint) {
    return matchEndpointKey(rule.endpoint, endpoint.key) || rule.endpoint === endpoint.operationId;
  }
  if (rule.operationId) {
    return rule.operationId === endpoint.operationId || rule.operationId === endpoint.key;
  }
  return true;
}

export interface ExtractedValue {
  name: string;
  value: Scalar;
  scope: 'role' | 'global';
}

/** Run the configured JSONPath extractors against a response body. */
export function applyExtraction(
  json: unknown,
  rules: ExtractRule[],
  endpoint: EndpointSpec,
): ExtractedValue[] {
  if (json === undefined || json === null) return [];
  const out: ExtractedValue[] = [];

  for (const rule of rules) {
    if (!ruleMatchesEndpoint(rule, endpoint)) continue;
    let results: unknown[];
    try {
      results = JSONPath({ path: rule.jsonpath, json: json as object, wrap: true }) as unknown[];
    } catch {
      continue;
    }
    if (!Array.isArray(results) || results.length === 0) continue;
    const raw = results[0];
    if (raw === undefined || raw === null) continue;

    const value: Scalar =
      typeof raw === 'object' ? JSON.stringify(raw) : (raw as string | number | boolean);
    out.push({ name: rule.name, value, scope: rule.scope ?? 'role' });
  }
  return out;
}
