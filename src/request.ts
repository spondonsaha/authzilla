import { EndpointSpec, RequestOverride, RoleConfig, Scalar } from './types';
import { applyAuth } from './auth';
import { interpolateDeep, interpolateString } from './vars';
import { stringifyValue } from './utils';

export interface BuiltRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  missing: string[];
}

export interface BuildOptions {
  /** BOLA / explicit variable overrides applied last (highest precedence). */
  overrides?: Record<string, Scalar>;
  /** Fallback used when a required parameter is absent from the role's own scope. */
  pullAnyOwned?: (name: string) => Scalar | undefined;
  /** Extra headers applied after authentication (bypass probes). */
  headers?: Record<string, string>;
  /** Keep dot segments and encoded slashes intact instead of letting URL normalize them. */
  preservePath?: boolean;
}

const BODY_METHODS = new Set(['post', 'put', 'patch', 'delete']);

export function buildRequest(
  baseUrl: string,
  endpoint: EndpointSpec,
  role: RoleConfig,
  vars: Record<string, Scalar>,
  override: RequestOverride | undefined,
  opts: BuildOptions = {},
): BuiltRequest {
  const merged: Record<string, Scalar> = {
    ...vars,
    ...(override?.path ?? {}),
    ...(opts.overrides ?? {}),
  };
  const missing: string[] = [];

  const resolve = (name: string): Scalar | undefined => {
    if (name in merged && merged[name] !== undefined && merged[name] !== '') return merged[name];
    return opts.pullAnyOwned?.(name);
  };

  const pathFilled = endpoint.pathTemplate.replace(
    /\{([A-Za-z_][A-Za-z0-9_]*)\}/g,
    (match, name: string) => {
      const value = resolve(name);
      if (value === undefined || value === '') {
        missing.push(name);
        return match;
      }
      const resolved =
        typeof value === 'string' ? interpolateString(value, merged) : stringifyValue(value);
      if (/\{\{/.test(resolved)) {
        missing.push(name);
        return match;
      }
      merged[name] = resolved;
      return encodeURIComponent(resolved);
    },
  );

  const url = new URL(baseUrl.replace(/\/+$/, '') + pathFilled);

  for (const param of endpoint.queryParams) {
    let value: Scalar | undefined = override?.query?.[param.name] ?? resolve(param.name);
    // Only fall back to a spec example for required params; optional examples are
    // placeholders (e.g. fake project ids) and must not be sent blindly.
    if (value === undefined && param.required && param.example !== undefined) {
      value = param.example as Scalar;
    }
    if (value === undefined) {
      if (param.required) missing.push(param.name);
      continue;
    }
    const asString =
      typeof value === 'string' ? interpolateString(value, merged) : stringifyValue(value);
    url.searchParams.set(param.name, asString);
  }

  const headers: Record<string, string> = {
    accept: 'application/json',
    'user-agent': 'authzilla/0.1',
    ...(role.headers ?? {}),
    ...(override?.headers ?? {}),
  };

  for (const param of endpoint.headerParams) {
    let value: Scalar | undefined = override?.headers?.[param.name] ?? resolve(param.name);
    if (value === undefined && param.required && param.example !== undefined) {
      value = param.example as Scalar;
    }
    if (value === undefined) {
      if (param.required) missing.push(param.name);
      continue;
    }
    headers[param.name.toLowerCase()] = interpolateString(stringifyValue(value), merged);
  }

  let body: string | undefined;
  const hasBody =
    BODY_METHODS.has(endpoint.method) &&
    (endpoint.bodyExample !== undefined || override?.body !== undefined);

  if (hasBody) {
    const source = override?.body !== undefined ? override.body : endpoint.bodyExample;
    const interpolated = interpolateDeep(source, merged);
    body = typeof interpolated === 'string' ? interpolateString(interpolated, merged) : JSON.stringify(interpolated);
    headers['content-type'] = endpoint.bodyContentType ?? 'application/json';
  }

  applyAuth(role.auth, headers, url);

  for (const [name, value] of Object.entries(opts.headers ?? {})) {
    headers[name.toLowerCase()] = value;
  }

  let finalUrl = url.toString();
  if (opts.preservePath) {
    const base = new URL(baseUrl.replace(/\/+$/, '') + '/');
    const basePath = base.pathname.replace(/\/+$/, '');
    finalUrl = `${base.origin}${basePath}${pathFilled}${url.search}`;
  }

  return { method: endpoint.method.toUpperCase(), url: finalUrl, headers, body, missing };
}
