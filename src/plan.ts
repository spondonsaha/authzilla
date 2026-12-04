import {
  BypassConfig,
  BypassVariant,
  EndpointSpec,
  RequestOverride,
  ScanConfig,
  Scalar,
} from './types';
import { collectVarRefs } from './vars';
import { matchEndpointKey } from './utils';
import { expectedAccess } from './policy';
import { bypassVariants } from './bypass';

export { expectedAccess, resolvePolicy } from './policy';

export interface RunState {
  globalVars: Record<string, Scalar>;
  scopes: Record<string, Record<string, Scalar>>;
  /** value-level ownership discovered while building state: varName -> [{value, owner}] */
  owned: Record<string, Array<{ value: Scalar; owner: string }>>;
}

export interface TestCase {
  endpoint: EndpointSpec;
  /** Endpoint actually used to build the request, when a bypass rewrites the path. */
  requestEndpoint?: EndpointSpec;
  role: string;
  owner?: string;
  resourceVariable?: string;
  resourceValue?: Scalar;
  overrides?: Record<string, Scalar>;
  headers?: Record<string, string>;
  bypass?: BypassVariant;
}

export function createState(config: ScanConfig): RunState {
  const state: RunState = {
    globalVars: { ...config.inputs },
    scopes: {},
    owned: {},
  };
  for (const role of Object.keys(config.roles)) state.scopes[role] = {};
  for (const seed of config.resources) addOwned(state, seed.var, seed.value, seed.owner);
  return state;
}

export function addOwned(state: RunState, name: string, value: Scalar, owner: string): void {
  const list = state.owned[name] ?? (state.owned[name] = []);
  const exists = list.some(e => String(e.value) === String(value) && e.owner === owner);
  if (!exists) list.push({ value, owner });
}

export function endpointOverride(
  config: ScanConfig,
  endpoint: EndpointSpec,
): RequestOverride | undefined {
  for (const [key, override] of Object.entries(config.requests)) {
    if (key === endpoint.operationId || matchEndpointKey(key, endpoint.key)) return override;
  }
  return undefined;
}

const STATE_METHODS = new Set(['get', 'post', 'head', 'options']);

/** Endpoints a role can run safely while it builds up its own resource state, in dependency order. */
export function buildStateOrder(
  config: ScanConfig,
  endpoints: EndpointSpec[],
  role: string,
): { ordered: EndpointSpec[]; warnings: string[] } {
  const warnings: string[] = [];
  const allowed = endpoints.filter(endpoint => {
    const override = endpointOverride(config, endpoint);
    if (override?.skip) return false;
    if (!STATE_METHODS.has(endpoint.method)) return false;
    return expectedAccess(config, role, endpoint) === 'allow';
  });

  const producerByVar = new Map<string, string>();
  for (const rule of config.extract) {
    if (!rule.endpoint && !rule.operationId) continue;
    const producer = endpoints.find(
      endpoint =>
        (rule.endpoint !== undefined &&
          (matchEndpointKey(rule.endpoint, endpoint.key) ||
            rule.endpoint === endpoint.operationId)) ||
        (rule.operationId !== undefined &&
          (rule.operationId === endpoint.operationId || rule.operationId === endpoint.key)),
    );
    if (producer) producerByVar.set(rule.name, producer.key);
  }

  const allowedKeys = new Set(allowed.map(e => e.key));
  const deps = new Map<string, Set<string>>();
  for (const endpoint of allowed) {
    const override = endpointOverride(config, endpoint);
    const refs = collectVarRefs(endpoint, override?.body, override?.query, override?.path);
    const set = new Set<string>();
    for (const ref of refs) {
      const producerKey = producerByVar.get(ref);
      if (producerKey && allowedKeys.has(producerKey) && producerKey !== endpoint.key) {
        set.add(producerKey);
      }
    }
    deps.set(endpoint.key, set);
  }

  const byKey = new Map(endpoints.map(e => [e.key, e]));
  const order: string[] = [];
  const done = new Set<string>();
  const visiting = new Set<string>();

  const visit = (key: string): void => {
    if (done.has(key)) return;
    if (visiting.has(key)) {
      warnings.push(`Dependency cycle involving "${key}"; execution order may be imperfect.`);
      return;
    }
    visiting.add(key);
    for (const dep of deps.get(key) ?? []) visit(dep);
    visiting.delete(key);
    done.add(key);
    order.push(key);
  };

  for (const endpoint of allowed) visit(endpoint.key);

  const ordered = order
    .map(key => byKey.get(key))
    .filter((endpoint): endpoint is EndpointSpec => endpoint !== undefined);
  for (const endpoint of allowed) {
    if (!ordered.includes(endpoint)) ordered.push(endpoint);
  }

  return { ordered, warnings };
}

/** Every endpoint a role is expected to be denied or has no policy decision, one case per (role, endpoint). */
export function buildBacCases(config: ScanConfig, endpoints: EndpointSpec[]): TestCase[] {
  const cases: TestCase[] = [];
  for (const role of Object.keys(config.roles)) {
    for (const endpoint of endpoints) {
      if (endpointOverride(config, endpoint)?.skip) continue;
      if (expectedAccess(config, role, endpoint) === 'allow') continue;
      cases.push({ endpoint, role });
    }
  }
  return cases;
}

/** Bypass variants for horizontal BOLA cases that are expected to be denied. */
export function buildBolaBypassCases(
  config: ScanConfig,
  endpoints: EndpointSpec[],
  state: RunState,
  options: BypassOptions = {},
): TestCase[] {
  const bypass: BypassConfig | undefined = config.policy.bypass;
  const enabled = options.enabled ?? bypass?.enabled ?? false;
  if (!enabled) return [];

  const allowWrites = options.allowWrites ?? bypass?.allowWrites ?? false;
  const cases: TestCase[] = [];

  for (const base of buildBolaCases(config, endpoints, state)) {
    if (!allowWrites && WRITE_METHODS.has(base.endpoint.method)) continue;
    for (const variant of bypassVariants(base.endpoint, bypass)) {
      cases.push({
        ...base,
        bypass: variant,
        headers: variant.headers,
        requestEndpoint:
          variant.path || variant.method
            ? {
                ...base.endpoint,
                ...(variant.path ? { pathTemplate: variant.path } : {}),
                ...(variant.method ? { method: variant.method } : {}),
              }
            : undefined,
      });
    }
  }

  return cases;
}

export const WRITE_METHODS = new Set(['post', 'put', 'patch', 'delete']);

export interface BypassOptions {
  enabled?: boolean;
  allowWrites?: boolean;
}

/**
 * Bypass cases: a role is expected to be denied, but the same request is retried with
 * path normalization and proxy/header tricks that sometimes skip authorization middleware.
 */
export function buildBypassCases(
  config: ScanConfig,
  endpoints: EndpointSpec[],
  options: BypassOptions = {},
): TestCase[] {
  const bypass: BypassConfig | undefined = config.policy.bypass;
  const enabled = options.enabled ?? bypass?.enabled ?? false;
  if (!enabled) return [];

  const allowWrites = options.allowWrites ?? bypass?.allowWrites ?? false;
  const cases: TestCase[] = [];

  for (const role of Object.keys(config.roles)) {
    for (const endpoint of endpoints) {
      if (endpointOverride(config, endpoint)?.skip) continue;
      if (!allowWrites && WRITE_METHODS.has(endpoint.method)) continue;
      if (expectedAccess(config, role, endpoint) !== 'deny') continue;

      for (const variant of bypassVariants(endpoint, bypass)) {
        cases.push({
          endpoint,
          role,
          bypass: variant,
          headers: variant.headers,
          requestEndpoint:
            variant.path || variant.method
              ? {
                  ...endpoint,
                  ...(variant.path ? { pathTemplate: variant.path } : {}),
                  ...(variant.method ? { method: variant.method } : {}),
                }
              : undefined,
        });
      }
    }
  }

  return cases;
}

/**
 * Horizontal cases: an actor that is *allowed* to use an endpoint is replayed with a
 * resource id owned by a different role. Expected result is always denial.
 */
export function buildBolaCases(
  config: ScanConfig,
  endpoints: EndpointSpec[],
  state: RunState,
): TestCase[] {
  const cases: TestCase[] = [];
  const seen = new Set<string>();
  const superRoles = new Set(config.policy.superRoles);
  const bolaVars = new Set(config.policy.bolaVars ?? []);

  for (const endpoint of endpoints) {
    const override = endpointOverride(config, endpoint);
    if (override?.skip) continue;

    const refs = collectVarRefs(endpoint, override?.body, override?.query, override?.path);
    for (const varName of refs) {
      if (bolaVars.size > 0 && !bolaVars.has(varName)) continue;
      const entries = state.owned[varName];
      if (!entries || entries.length === 0) continue;

      for (const entry of entries) {
        for (const actor of Object.keys(config.roles)) {
          if (actor === entry.owner) continue;
          if (superRoles.has(actor)) continue;
          if (expectedAccess(config, actor, endpoint) !== 'allow') continue;

          const key = `${endpoint.key}|${varName}|${String(entry.value)}|${actor}`;
          if (seen.has(key)) continue;
          seen.add(key);

          cases.push({
            endpoint,
            role: actor,
            owner: entry.owner,
            resourceVariable: varName,
            resourceValue: entry.value,
            overrides: { [varName]: entry.value },
          });
        }
      }
    }
  }
  return cases;
}

