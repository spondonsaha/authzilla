import {
  AccessDecision,
  EndpointSpec,
  ObservedEvent,
  PolicyDecision,
  ScanConfig,
} from './types';
import { matchEndpointKey } from './utils';

const DEFAULT_ALLOW_STATUSES = [200, 201, 202, 203, 204, 205, 206, 207, 208, 226];
const DEFAULT_OBSERVED_DENY_STATUSES = [401, 403, 404];
const ADMIN_PATH =
  /\/(admin|administration|billing|permissions|roles|audit|api-keys|apikeys|secrets|tokens|webhooks|integrations|settings)(\/|$)/i;
const PRIVILEGED_ROLE = /(^|[-_.])(admin|owner|root|super)([-_.]|$)/i;

function isEndpoint(value: EndpointSpec | string): value is EndpointSpec {
  return typeof value === 'object';
}

function endpointKey(value: EndpointSpec | string): string {
  return isEndpoint(value) ? value.key : value;
}

function manualAccess(
  config: ScanConfig,
  role: string,
  key: string,
): PolicyDecision | undefined {
  const rules = config.policy.rules.filter(rule => rule.role === role);
  const allowed = rules.find(rule =>
    rule.allow.some(pattern => matchEndpointKey(pattern, key)),
  );
  const denied = rules.find(rule =>
    (rule.deny ?? []).some(pattern => matchEndpointKey(pattern, key)),
  );

  if (denied) {
    const pattern = (denied.deny ?? []).find(item => matchEndpointKey(item, key))!;
    return {
      access: 'deny',
      source: 'manual',
      reason: `manual deny rule "${pattern}"`,
    };
  }
  if (allowed) {
    const pattern = allowed.allow.find(item => matchEndpointKey(item, key))!;
    return {
      access: 'allow',
      source: 'manual',
      reason: `manual allow rule "${pattern}"`,
    };
  }
  if (config.policy.mode === 'authoritative' && rules.length > 0) {
    return {
      access: 'deny',
      source: 'manual',
      reason: 'role has an authoritative allow-list and no pattern matched',
    };
  }
  return undefined;
}

function statusMatches(status: number, statuses: number[]): boolean {
  if (statuses.length === 0) return false;
  return statuses.includes(status);
}

function stripBasePath(rawPath: string, baseUrl?: string): string {
  if (!baseUrl) return rawPath;
  try {
    const base = new URL(baseUrl).pathname.replace(/\/$/, '');
    if (base && (rawPath === base || rawPath.startsWith(`${base}/`))) {
      return rawPath.slice(base.length) || '/';
    }
  } catch {
    // ignore malformed baseUrl
  }
  return rawPath;
}

function pathMatchesTemplate(observedPath: string, template: string): boolean {
  const observed = observedPath.split('/').filter(Boolean);
  const expected = template.split('/').filter(Boolean);
  if (observed.length !== expected.length) return false;
  for (let i = 0; i < expected.length; i += 1) {
    const part = expected[i];
    if (/^\{.+\}$/.test(part)) continue;
    if (part.toLowerCase() !== observed[i].toLowerCase()) return false;
  }
  return true;
}

function observedPath(event: ObservedEvent): string | undefined {
  if (event.path) return event.path;
  if (event.url) return safePathname(event.url);
  if (event.endpoint) {
    const raw = event.endpoint.trim();
    if (/^https?:\/\//i.test(raw)) return safePathname(raw);
    const candidate = raw.includes(' ') ? raw.split(/\s+/).slice(1).join(' ') : raw;
    return candidate.split('?')[0];
  }
  return undefined;
}

function observedMatches(event: ObservedEvent, endpoint: EndpointSpec | string): boolean {
  const key = endpointKey(endpoint);
  const method = isEndpoint(endpoint) ? endpoint.method.toUpperCase() : key.split(' ')[0];
  const path = isEndpoint(endpoint)
    ? endpoint.pathTemplate
    : key.split(' ').slice(1).join(' ');

  let eventMethod = event.method?.toUpperCase();
  if (!eventMethod && event.endpoint && /^[A-Za-z]+\s+\//.test(event.endpoint.trim())) {
    eventMethod = event.endpoint.trim().split(/\s+/)[0].toUpperCase();
  }
  if (eventMethod && eventMethod !== method) return false;

  const pathValue = observedPath(event);
  if (!pathValue) return false;

  return (
    pathMatchesTemplate(pathValue, path) ||
    matchEndpointKey(pathValue, path) ||
    matchEndpointKey(pathValue, key) ||
    matchEndpointKey(`${method} ${pathValue}`, key)
  );
}

function safePathname(value: string): string | undefined {
  try {
    return new URL(value).pathname;
  } catch {
    return undefined;
  }
}

function observedAccess(
  config: ScanConfig,
  role: string,
  endpoint: EndpointSpec | string,
): PolicyDecision | undefined {
  const observed = config.policy.observed;
  if (!observed || observed.events.length === 0) return undefined;

  const allowStatuses =
    observed.allowStatuses.length > 0 ? observed.allowStatuses : DEFAULT_ALLOW_STATUSES;
  const denyStatuses =
    observed.denyStatuses.length > 0 ? observed.denyStatuses : DEFAULT_OBSERVED_DENY_STATUSES;

  let sawAllow = false;
  let sawDeny = false;
  let sawEvent = false;

  for (const event of observed.events) {
    if (event.role !== role) continue;
    if (!observedMatches(event, endpoint)) continue;
    sawEvent = true;

    if (event.status === undefined) {
      sawAllow = true;
    } else if (statusMatches(event.status, allowStatuses)) {
      sawAllow = true;
    } else if (statusMatches(event.status, denyStatuses)) {
      sawDeny = true;
    }
  }

  if (!sawEvent) return undefined;
  if (sawAllow) {
    return {
      access: 'allow',
      source: 'observed',
      reason: 'observed successful traffic',
    };
  }
  if (sawDeny) {
    return {
      access: 'deny',
      source: 'observed',
      reason: 'observed denied traffic',
    };
  }
  return undefined;
}

function hasSecurity(security: unknown): boolean {
  return (
    Array.isArray(security) &&
    security.some(
      requirement =>
        requirement !== null &&
        typeof requirement === 'object' &&
        Object.keys(requirement as Record<string, unknown>).length > 0,
    )
  );
}

function isExplicitlyPublic(security: unknown): boolean {
  if (!Array.isArray(security)) return false;
  if (security.length === 0) return true;
  return security.some(
    requirement =>
      requirement !== null &&
      typeof requirement === 'object' &&
      Object.keys(requirement as Record<string, unknown>).length === 0,
  );
}

function inferredAccess(
  config: ScanConfig,
  role: string,
  endpoint: EndpointSpec | string,
): PolicyDecision | undefined {
  const mode = config.policy.infer;
  if (mode === 'none' || !isEndpoint(endpoint)) return undefined;

  if (isExplicitlyPublic(endpoint.security)) {
    return {
      access: 'allow',
      source: 'inferred',
      reason: 'OpenAPI marks the operation public',
    };
  }

  const roleConfig = config.roles[role];
  const authenticated = roleConfig && roleConfig.auth.type !== 'none';
  const privileged =
    config.policy.superRoles.includes(role) || PRIVILEGED_ROLE.test(role);

  if (!authenticated && hasSecurity(endpoint.security)) {
    return {
      access: 'deny',
      source: 'inferred',
      reason: 'anonymous role on an operation with security requirements',
    };
  }

  if (mode === 'aggressive' && ADMIN_PATH.test(endpoint.pathTemplate)) {
    if (!privileged) {
      return {
        access: 'deny',
        source: 'inferred',
        reason: 'non-privileged role on an administrative path',
      };
    }
    return {
      access: 'allow',
      source: 'inferred',
      reason: 'privileged role on an administrative path',
    };
  }

  return undefined;
}

function fallbackAccess(config: ScanConfig): PolicyDecision {
  const decision = config.policy.default;
  if (decision === 'unknown') {
    return {
      access: 'unknown',
      source: 'unknown',
      reason: 'policy.default is unknown',
    };
  }
  return {
    access: decision,
    source: 'default',
    reason: `policy.default=${decision}`,
  };
}

/**
 * Resolve access with precedence:
 * manual/matrix -> observed traffic -> inferred heuristics -> configured default -> unknown.
 *
 * In authoritative mode, any role that has manual rules is treated as an allow-list:
 * an endpoint that does not match is denied, preserving pre-hybrid behaviour.
 */
export function resolvePolicy(
  config: ScanConfig,
  role: string,
  endpoint: EndpointSpec | string,
): PolicyDecision {
  const key = endpointKey(endpoint);
  const manual = manualAccess(config, role, key);
  if (manual) return manual;

  if (config.policy.mode === 'authoritative') return fallbackAccess(config);

  const observed = observedAccess(config, role, endpoint);
  if (observed) return observed;

  const inferred = inferredAccess(config, role, endpoint);
  if (inferred) return inferred;

  return fallbackAccess(config);
}

export function expectedAccess(
  config: ScanConfig,
  role: string,
  endpoint: EndpointSpec | string,
): AccessDecision {
  return resolvePolicy(config, role, endpoint).access;
}

/**
 * Normalize observed traffic from a JSON/YAML file.
 *
 * Accepted shapes:
 *   - [{ role, endpoint }] or [{ role, method, path, status }]
 *   - { events: [...] }
 *   - { member: ["GET /pets"], admin: { allow: [...], deny: [...] } }
 */
type RawObservedEvent = Omit<ObservedEvent, 'status'> & { status?: unknown };

export function normalizeObservedPayload(
  payload: unknown,
  baseUrl?: string,
): ObservedEvent[] {
  const events: ObservedEvent[] = [];

  const push = (event: RawObservedEvent, where: string): void => {
    if (!event.role || typeof event.role !== 'string') {
      throw new Error(`Observed traffic ${where} is missing a string role.`);
    }
    if (!event.endpoint && !event.path && !event.url) {
      throw new Error(
        `Observed traffic ${where} for role "${event.role}" needs endpoint, path, or url.`,
      );
    }

    const path = event.path ?? (event.url ? safePathname(event.url) : undefined);
    const normalizedPath = path ? stripBasePath(path.split('?')[0], baseUrl) : undefined;
    const method = event.method ? event.method.toUpperCase() : undefined;
    const rawEndpoint = event.endpoint?.trim();
    const endpointPath = rawEndpoint
      ? /^https?:\/\//i.test(rawEndpoint)
        ? safePathname(rawEndpoint)
        : rawEndpoint.includes(' ')
          ? rawEndpoint.split(/\s+/).slice(1).join(' ')
          : rawEndpoint
      : undefined;
    const endpointMethod = rawEndpoint
      ? /^[A-Za-z]+\s+\//.test(rawEndpoint)
        ? rawEndpoint.split(/\s+/)[0].toUpperCase()
        : method
      : method;
    const normalizedEndpoint =
      endpointPath !== undefined
        ? `${endpointMethod ? `${endpointMethod} ` : ''}${stripBasePath(endpointPath.split('?')[0], baseUrl)}`
        : normalizedPath
          ? `${method ? `${method} ` : ''}${normalizedPath}`
          : undefined;

    const status =
      typeof event.status === 'number'
        ? event.status
        : typeof event.status === 'string' && event.status.trim() !== ''
          ? Number(event.status)
          : undefined;
    if (status !== undefined && !Number.isFinite(status)) {
      throw new Error(`Observed traffic ${where} has a non-numeric status.`);
    }

    events.push({
      role: event.role,
      method: endpointMethod,
      path: normalizedPath,
      endpoint: normalizedEndpoint,
      status,
    });
  };

  const pushRaw = (raw: unknown, where: string, roleFallback?: string): void => {
    if (typeof raw === 'string') {
      push({ role: roleFallback ?? '', endpoint: raw }, where);
      return;
    }
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error(`Observed traffic ${where} must be an object or endpoint string.`);
    }
    const record = raw as Record<string, unknown>;
    push(
      {
        role: typeof record.role === 'string' ? record.role : roleFallback ?? '',
        endpoint: typeof record.endpoint === 'string' ? record.endpoint : undefined,
        method: typeof record.method === 'string' ? record.method : undefined,
        path: typeof record.path === 'string' ? record.path : undefined,
        url: typeof record.url === 'string' ? record.url : undefined,
        status: record.status,
      },
      where,
    );
  };

  if (Array.isArray(payload)) {
    payload.forEach((entry, index) => pushRaw(entry, `[${index}]`));
    return events;
  }

  if (!payload || typeof payload !== 'object') {
    throw new Error('Observed traffic must be an array or object.');
  }

  const record = payload as Record<string, unknown>;
  if (Array.isArray(record.events)) {
    record.events.forEach((entry, index) => pushRaw(entry, `events[${index}]`));
    return events;
  }

  for (const [role, value] of Object.entries(record)) {
    if (Array.isArray(value)) {
      value.forEach((entry, index) => pushRaw(entry, `${role}[${index}]`, role));
      continue;
    }
    if (value && typeof value === 'object') {
      const group = value as Record<string, unknown>;
      for (const [kind, entries] of Object.entries(group)) {
        if (!Array.isArray(entries)) continue;
        const status = kind === 'deny' ? 403 : undefined;
        entries.forEach((entry, index) =>
          pushRaw(
            typeof entry === 'string'
              ? { endpoint: entry, status }
              : { ...(entry as Record<string, unknown>), status: (entry as Record<string, unknown>).status ?? status },
            `${role}.${kind}[${index}]`,
            role,
          ),
        );
      }
      continue;
    }
    throw new Error(`Observed traffic for role "${role}" must be an array or object.`);
  }

  return events;
}
