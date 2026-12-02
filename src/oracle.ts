import { Attempt, Finding, Severity } from './types';
import { bodyConfirmsValue, hasStringBody } from './utils';

const WRITE_METHODS = new Set(['post', 'put', 'patch', 'delete']);

function isEmptyGraphQLData(value: unknown): boolean {
  if (value === null || value === undefined) return true;
  if (Array.isArray(value)) return value.length === 0;
  if (typeof value === 'object') {
    const values = Object.values(value as Record<string, unknown>);
    return values.length === 0 || values.every(isEmptyGraphQLData);
  }
  return false;
}

/** GraphQL often returns HTTP 200 with `errors` and null data for authorization failures. */
export function isGraphQLDenied(endpoint: Attempt['endpoint'], json: unknown): boolean {
  if (!endpoint.graphql || !json || typeof json !== 'object') return false;
  const payload = json as { errors?: unknown; data?: unknown };
  if (!Array.isArray(payload.errors) || payload.errors.length === 0) return false;
  return payload.data === undefined || payload.data === null || isEmptyGraphQLData(payload.data);
}

/**
 * Decide whether an unauthorized 2xx response is a finding, and how severe.
 * `denyStatuses` (401/403/404 by default) count as a correct denial.
 */
export function evaluateAttempt(attempt: Attempt, denyStatuses: number[]): void {
  const res = attempt.response;
  if (!res) {
    if (attempt.error) attempt.outcome = 'error';
    return;
  }

  const status = res.status;
  const gqlDenied = isGraphQLDenied(attempt.endpoint, res.json);
  const success = status >= 200 && status < 300 && !gqlDenied;
  const denied = denyStatuses.includes(status) || gqlDenied;

  if (attempt.expected === 'unknown') {
    attempt.outcome = 'unknown';
    attempt.note =
      `${success ? 'Accessible' : denied ? 'Denied' : 'Responded'} (HTTP ${status}); ` +
      'no policy decision. Add a manual rule, observed traffic, or set policy.default.';
    return;
  }

  if (attempt.expected === 'allow') {
    if (success) {
      attempt.outcome = 'pass';
    } else if (denied) {
      attempt.outcome = 'info';
      attempt.note = `Access denied (HTTP ${status}) although policy expects allow.`;
    } else {
      attempt.outcome = 'inconclusive';
      attempt.note = `Expected 2xx but got HTTP ${status}.`;
    }
    return;
  }

  if (denied) {
    attempt.outcome = 'pass';
    return;
  }

  if (!success) {
    attempt.outcome = 'inconclusive';
    attempt.note = `Expected denial (${denyStatuses.join('/')}) but got HTTP ${status}.`;
    return;
  }

  attempt.outcome = 'vuln';
  attempt.finding = buildFinding(attempt, status);
}

function buildFinding(attempt: Attempt, status: number): Finding {
  const res = attempt.response!;
  const isBola = attempt.kind === 'bola';
  const isBypass = attempt.kind === 'bypass';
  const write = WRITE_METHODS.has(attempt.endpoint.method);
  const bodyText = res.body ?? '';
  const hasData = hasStringBody(bodyText);

  const confirmed =
    isBola && attempt.resourceValue !== undefined
      ? bodyConfirmsValue(res.json, bodyText, attempt.resourceValue)
      : false;

  let severity: Severity;
  if (isBola) {
    if (confirmed || write) severity = 'critical';
    else if (hasData) severity = 'high';
    else severity = 'medium';
  } else if (isBypass && write) {
    severity = 'critical';
  } else if (write || hasData) {
    severity = 'high';
  } else {
    severity = 'medium';
  }

  const endpointKey = attempt.endpoint.key;
  const owner = attempt.owner ?? 'unknown';

  let message: string;
  if (isBola) {
    const resource = `${attempt.resourceVariable ?? 'resource'}=${String(attempt.resourceValue)}`;
    if (confirmed) {
      message =
        `"${attempt.actor}" read or changed ${resource} owned by "${owner}" via ${endpointKey} ` +
        `(HTTP ${status}); the response confirmed the other role's object.`;
    } else if (write) {
      message =
        `"${attempt.actor}" successfully performed a state-changing request on ${resource} owned by "${owner}" ` +
        `via ${endpointKey} (HTTP ${status}).`;
    } else {
      message =
        `"${attempt.actor}" received a success (HTTP ${status}) for ${resource} owned by "${owner}" via ${endpointKey}; ` +
        `the body did not confirm the id â€” verify manually.`;
    }
  } else if (isBypass) {
    const variant = attempt.bypass;
    const resource =
      attempt.resourceVariable !== undefined
        ? ` with ${attempt.resourceVariable}=${String(attempt.resourceValue)}` +
          (attempt.owner ? ` owned by "${attempt.owner}"` : '')
        : '';
    message =
      `"${attempt.actor}" reached ${endpointKey}${resource} which policy marks as deny ` +
      `(HTTP ${status}) using bypass ${
        variant ? `"${variant.name}" (${variant.description})` : 'variant'
      }. This is an authorization-bypass candidate; verify the response and server-side policy.`;
  } else {
    message =
      `"${attempt.actor}" reached ${endpointKey} which policy marks as deny (HTTP ${status}). ` +
      `This is a vertical privilege-escalation (BAC) candidate.`;
  }

  return {
    id: attempt.id.replace(/^T-/, 'F-'),
    type: isBypass ? 'BYPASS' : isBola ? 'BOLA' : 'BAC',
    severity,
    endpoint: endpointKey,
    method: attempt.endpoint.method.toUpperCase(),
    actor: attempt.actor,
    owner: attempt.owner,
    expected: attempt.expected === 'allow' ? 'allow' : 'deny',
    status,
    policySource: attempt.policySource,
    resourceVariable: attempt.resourceVariable,
    resourceValue: attempt.resourceValue,
    resourceConfirmed: confirmed,
    bypass: attempt.bypass,
    message,
    request: attempt.request!,
    response: res,
  };
}

