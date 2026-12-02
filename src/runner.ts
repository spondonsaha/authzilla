import {
  Attempt,
  EndpointSpec,
  HttpRequestRecord,
  HttpResponseRecord,
  Outcome,
  ScanConfig,
  ScanResult,
  Scalar,
} from './types';
import { BuiltRequest, buildRequest } from './request';
import {
  TestCase,
  RunState,
  addOwned,
  buildBacCases,
  buildBolaBypassCases,
  buildBolaCases,
  buildBypassCases,
  buildStateOrder,
  createState,
  endpointOverride,
  resolvePolicy,
} from './plan';
import { applyExtraction } from './vars';
import { evaluateAttempt } from './oracle';
import { mapLimit, matchEndpointKey, safeJsonParse } from './utils';

const WRITE_METHODS = new Set(['post', 'put', 'patch', 'delete']);
const OUTCOMES: Outcome[] = ['pass', 'vuln', 'info', 'error', 'skipped', 'inconclusive', 'unknown'];

export interface RunOptions {
  only?: string[];
  roles?: string[];
  dryRun?: boolean;
  safe?: boolean;
  bola?: boolean;
  bypass?: boolean;
  bypassWrites?: boolean;
  concurrency?: number;
  timeoutMs?: number;
  verbose?: boolean;
  onProgress?: (message: string) => void;
}

let sequence = 0;
function nextAttemptId(): string {
  sequence += 1;
  return `T-${String(sequence).padStart(3, '0')}`;
}

function matchesOnly(endpoint: EndpointSpec, patterns?: string[]): boolean {
  if (!patterns || patterns.length === 0) return true;
  return patterns.some(raw => {
    const pattern = raw.trim();
    if (!pattern) return true;
    if (/^[A-Za-z]+\s+\//.test(pattern)) return matchEndpointKey(pattern, endpoint.key);
    if (/^(get|post|put|patch|delete|head|options)$/i.test(pattern)) {
      return endpoint.method === pattern.toLowerCase();
    }
    return (
      endpoint.key.toLowerCase().includes(pattern.toLowerCase()) ||
      endpoint.pathTemplate.toLowerCase().includes(pattern.toLowerCase())
    );
  });
}

function varsForRole(state: RunState, role: string): Record<string, Scalar> {
  return { role, ...state.globalVars, ...(state.scopes[role] ?? {}) };
}

function pullAnyOwned(state: RunState, name: string): Scalar | undefined {
  const list = state.owned[name];
  return list && list.length > 0 ? list[0].value : undefined;
}

function recordQuery(url: string): Record<string, string> {
  const out: Record<string, string> = {};
  try {
    const parsed = new URL(url);
    parsed.searchParams.forEach((value, key) => {
      out[key] = value;
    });
  } catch {
    // ignore malformed URL
  }
  return out;
}

async function sendRequest(
  request: BuiltRequest,
  timeoutMs: number,
  followRedirects: boolean,
): Promise<{ response?: HttpResponseRecord; error?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(request.url, {
      method: request.method,
      headers: request.headers,
      body: request.body,
      signal: controller.signal,
      redirect: followRedirects ? 'follow' : 'manual',
    });
    const text = await res.text();
    const headers: Record<string, string> = {};
    res.headers.forEach((value, key) => {
      headers[key] = value;
    });
    return {
      response: {
        status: res.status,
        headers,
        body: text,
        json: safeJsonParse(text),
        location: headers['location'],
      },
    };
  } catch (error) {
    const err = error as Error;
    return {
      error: err.name === 'AbortError' ? `timeout after ${timeoutMs}ms` : err.message,
    };
  } finally {
    clearTimeout(timer);
  }
}

interface ExecuteOptions {
  timeoutMs: number;
  dryRun: boolean;
  followRedirects: boolean;
}

async function executeCase(
  config: ScanConfig,
  state: RunState,
  testCase: TestCase,
  kind: Attempt['kind'],
  options: ExecuteOptions,
): Promise<Attempt> {
  const role = config.roles[testCase.role];
  const decision = resolvePolicy(config, testCase.role, testCase.endpoint);
  const expected = kind === 'bola' || kind === 'bypass' ? 'deny' : decision.access;
  const attempt: Attempt = {
    id: nextAttemptId(),
    kind,
    endpoint: testCase.endpoint,
    actor: testCase.role,
    owner: testCase.owner,
    expected,
    policySource: decision.source,
    outcome: 'skipped',
    resourceVariable: testCase.resourceVariable,
    resourceValue: testCase.resourceValue,
    bypass: testCase.bypass,
  };

  if (!role) {
    attempt.note = `unknown role "${testCase.role}"`;
    return attempt;
  }

  const vars = varsForRole(state, testCase.role);
  const requestEndpoint = testCase.requestEndpoint ?? testCase.endpoint;
  const override = endpointOverride(config, requestEndpoint);
  const pull =
    kind === 'state' ? undefined : (name: string) => pullAnyOwned(state, name);

  let built: BuiltRequest;
  try {
    built = buildRequest(config.target.baseUrl, requestEndpoint, role, vars, override, {
      overrides: testCase.overrides,
      pullAnyOwned: pull,
      headers: testCase.headers,
      preservePath: testCase.bypass?.path !== undefined,
    });
  } catch (error) {
    attempt.note = `request build failed: ${(error as Error).message}`;
    return attempt;
  }

  if (built.missing.length > 0) {
    attempt.note = `missing variable(s): ${built.missing.join(', ')}`;
    return attempt;
  }

  const requestRecord: HttpRequestRecord = {
    method: built.method,
    url: built.url,
    headers: built.headers,
    query: recordQuery(built.url),
    body: built.body,
  };
  attempt.request = requestRecord;

  if (options.dryRun) {
    attempt.outcome = 'skipped';
    attempt.note = 'dry-run (request not sent)';
    return attempt;
  }

  const { response, error } = await sendRequest(built, options.timeoutMs, options.followRedirects);
  if (error || !response) {
    attempt.error = error ?? 'no response';
    attempt.outcome = 'error';
    return attempt;
  }

  attempt.response = response;
  evaluateAttempt(attempt, config.policy.denyStatuses);
  return attempt;
}

function partitionByMutation(cases: TestCase[]): { safe: TestCase[]; write: TestCase[] } {
  const safe: TestCase[] = [];
  const write: TestCase[] = [];
  for (const c of cases) {
    if (WRITE_METHODS.has(c.endpoint.method)) write.push(c);
    else safe.push(c);
  }
  return { safe, write };
}

function countOutcomes(attempts: Attempt[]): Record<Outcome, number> {
  const counts = {} as Record<Outcome, number>;
  for (const outcome of OUTCOMES) counts[outcome] = 0;
  for (const attempt of attempts) counts[attempt.outcome] += 1;
  return counts;
}

export async function runScan(
  config: ScanConfig,
  endpoints: EndpointSpec[],
  options: RunOptions = {},
): Promise<ScanResult> {
  const startedAt = new Date().toISOString();
  const warnings: string[] = [];
  const attempts: Attempt[] = [];

  const allRoles = Object.keys(config.roles);
  const roles = allRoles.filter(
    role => !options.roles || options.roles.length === 0 || options.roles.includes(role),
  );
  for (const requested of options.roles ?? []) {
    if (!allRoles.includes(requested)) warnings.push(`Requested role "${requested}" is not defined.`);
  }
  if (roles.length === 0) throw new Error('No roles selected; nothing to test.');

  const onlyMatched = endpoints.filter(endpoint => matchesOnly(endpoint, options.only));
  if (onlyMatched.length === 0) throw new Error('No endpoints matched the --only filter.');

  const coverage = config.policy.coverage ?? [];
  const selectedEndpoints =
    coverage.length > 0
      ? onlyMatched.filter(endpoint =>
          coverage.some(pattern => matchEndpointKey(pattern, endpoint.key)),
        )
      : onlyMatched;
  if (selectedEndpoints.length === 0) {
    throw new Error('No endpoints matched the configured policy.coverage.');
  }

  const timeoutMs = options.timeoutMs ?? config.defaults.timeoutMs;
  const concurrency = options.concurrency ?? config.defaults.concurrency;
  const followRedirects = config.defaults.followRedirects;
  const executeOptions: ExecuteOptions = { timeoutMs, dryRun: !!options.dryRun, followRedirects };

  const state = createState(config);

  // Phase 1: each role builds its own resource state (GET/POST only), extracting ids by JSONPath.
  await mapLimit(roles, concurrency, async role => {
    const { ordered, warnings: orderWarnings } = buildStateOrder(config, selectedEndpoints, role);
    warnings.push(...orderWarnings);
    const scope = state.scopes[role] ?? (state.scopes[role] = {});

    for (const endpoint of ordered) {
      const attempt = await executeCase(
        config,
        state,
        { endpoint, role },
        'state',
        executeOptions,
      );
      attempts.push(attempt);

      const response = attempt.response;
      if (response && response.status >= 200 && response.status < 300 && response.json !== undefined) {
        const extracted = applyExtraction(response.json, config.extract, endpoint);
        for (const value of extracted) {
          scope[value.name] = value.value;
          if (value.scope === 'global') state.globalVars[value.name] = value.value;
          addOwned(state, value.name, value.value, role);
        }
        if (extracted.length > 0) {
          warnings.push(
            `state[${role}] ${endpoint.key} -> ${extracted
              .map(v => `${v.name}=${String(v.value)}`)
              .join(', ')}`,
          );
        }
      }

      options.onProgress?.(
        `state ${role} ${endpoint.key} -> ${
          response ? response.status : attempt.error ?? attempt.note ?? 'skipped'
        }`,
      );
    }
  });

  // Phase 2: vertical BAC (deny-expected endpoints), safe requests before mutations.
  const bac = buildBacCases(config, selectedEndpoints).filter(
    c => roles.includes(c.role) && !(options.safe && WRITE_METHODS.has(c.endpoint.method)),
  );
  const bacParts = partitionByMutation(bac);
  for (const part of [bacParts.safe, bacParts.write]) {
    const results = await mapLimit(part, concurrency, async testCase => {
      const attempt = await executeCase(config, state, testCase, 'bac', executeOptions);
      options.onProgress?.(
        `bac ${testCase.role} ${testCase.endpoint.key} -> ${
          attempt.response?.status ?? attempt.error ?? attempt.note ?? 'skipped'
        }`,
      );
      return attempt;
    });
    attempts.push(...results);
  }

  // Phase 2.5: authorization bypass probes on deny-expected endpoints.
  const bypassEnabled =
    options.bypass === true ||
    options.bypassWrites === true ||
    config.policy.bypass?.enabled === true;
  const allowBypassWrites =
    !options.safe &&
    (options.bypassWrites === true || config.policy.bypass?.allowWrites === true);
  if (bypassEnabled) {
    const alreadyVulnerable = new Set(
      attempts
        .filter(attempt => attempt.kind === 'bac' && attempt.outcome === 'vuln')
        .map(attempt => `${attempt.actor}|${attempt.endpoint.key}`),
    );
    const bypass = buildBypassCases(config, selectedEndpoints, {
      enabled: true,
      allowWrites: allowBypassWrites,
    }).filter(
      c => roles.includes(c.role) && !alreadyVulnerable.has(`${c.role}|${c.endpoint.key}`),
    );
    const bypassParts = partitionByMutation(bypass);
    for (const part of [bypassParts.safe, bypassParts.write]) {
      const results = await mapLimit(part, concurrency, async testCase => {
        const attempt = await executeCase(config, state, testCase, 'bypass', executeOptions);
        options.onProgress?.(
          `bypass ${testCase.role} ${testCase.endpoint.key} [${
            testCase.bypass?.name ?? 'unknown'
          }] -> ${attempt.response?.status ?? attempt.error ?? attempt.note ?? 'skipped'}`,
        );
        return attempt;
      });
      attempts.push(...results);
    }
  }

  // Phase 3: horizontal BOLA (actor allowed on endpoint, but using another role's object id).
  if (options.bola !== false) {
    const bola = buildBolaCases(config, selectedEndpoints, state).filter(
      c => roles.includes(c.role) && !(options.safe && WRITE_METHODS.has(c.endpoint.method)),
    );
    const bolaParts = partitionByMutation(bola);
    for (const part of [bolaParts.safe, bolaParts.write]) {
      const results = await mapLimit(part, concurrency, async testCase => {
        const attempt = await executeCase(config, state, testCase, 'bola', executeOptions);
        options.onProgress?.(
          `bola ${testCase.role} ${testCase.endpoint.key} -> ${
            attempt.response?.status ?? attempt.error ?? attempt.note ?? 'skipped'
          }`,
        );
        return attempt;
      });
      attempts.push(...results);
    }
  }

  // Phase 4: bypass variants for BOLA cases that were not already exploitable.
  if (bypassEnabled && options.bola !== false) {
    const alreadyVulnerable = new Set(
      attempts
        .filter(attempt => attempt.kind === 'bola' && attempt.outcome === 'vuln')
        .map(
          attempt =>
            `${attempt.actor}|${attempt.endpoint.key}|${attempt.resourceVariable}|` +
            `${String(attempt.resourceValue)}`,
        ),
    );
    const bolaBypass = buildBolaBypassCases(config, selectedEndpoints, state, {
      enabled: true,
      allowWrites: allowBypassWrites,
    }).filter(
      c =>
        roles.includes(c.role) &&
        !alreadyVulnerable.has(
          `${c.role}|${c.endpoint.key}|${c.resourceVariable}|${String(c.resourceValue)}`,
        ),
    );
    const parts = partitionByMutation(bolaBypass);
    for (const part of [parts.safe, parts.write]) {
      const results = await mapLimit(part, concurrency, async testCase => {
        const attempt = await executeCase(config, state, testCase, 'bypass', executeOptions);
        options.onProgress?.(
          `bypass-bola ${testCase.role} ${testCase.endpoint.key} [${
            testCase.bypass?.name ?? 'unknown'
          }] -> ${attempt.response?.status ?? attempt.error ?? attempt.note ?? 'skipped'}`,
        );
        return attempt;
      });
      attempts.push(...results);
    }
  }

  if (bypassEnabled && !attempts.some(attempt => attempt.kind === 'bypass')) {
    warnings.push(
      'Bypass probes were enabled but no unmatched deny-expected endpoints remained.',
    );
  }

  const unknownCount = attempts.filter(attempt => attempt.outcome === 'unknown').length;
  if (unknownCount > 0) {
    warnings.push(
      `${unknownCount} attempt(s) had no policy decision (unknown). ` +
        'Add manual rules, observed traffic, or set policy.default to allow/deny.',
    );
  }

  const finishedAt = new Date().toISOString();
  const findings = attempts
    .map(attempt => attempt.finding)
    .filter((finding): finding is NonNullable<typeof finding> => finding !== undefined);

  return {
    startedAt,
    finishedAt,
    target: config.target.baseUrl,
    endpointCount: selectedEndpoints.length,
    roles,
    counts: countOutcomes(attempts),
    errorCount: attempts.filter(a => a.outcome === 'error').length,
    warnings: [...new Set(warnings)],
    findings,
    attempts,
  };
}

