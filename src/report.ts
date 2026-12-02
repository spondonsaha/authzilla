import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import pc from 'picocolors';
import {
  Attempt,
  Finding,
  HttpRequestRecord,
  HttpResponseRecord,
  ScanResult,
  Severity,
} from './types';
import { deepClone, nowStamp, redactHeaders, redactQuery, truncate } from './utils';
import { isGraphQLDenied } from './oracle';

const SEV_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const SEV_COLOR: Record<Severity, (s: string) => string> = {
  critical: s => pc.bold(pc.red(s)),
  high: s => pc.bold(pc.magenta(s)),
  medium: s => pc.bold(pc.yellow(s)),
  low: s => pc.blue(s),
  info: s => pc.dim(s),
};

export function sanitizeResult(result: ScanResult): ScanResult {
  const clone = deepClone(result);
  for (const attempt of clone.attempts) sanitizeAttempt(attempt);
  for (const finding of clone.findings) {
    sanitizeRequest(finding.request);
    sanitizeResponse(finding.response);
  }
  return clone;
}

function sanitizeAttempt(attempt: Attempt): void {
  if (attempt.request) sanitizeRequest(attempt.request);
  if (attempt.response) sanitizeResponse(attempt.response);
  if (attempt.error) attempt.error = truncate(attempt.error, 400);
  if (attempt.finding) {
    sanitizeRequest(attempt.finding.request);
    sanitizeResponse(attempt.finding.response);
  }
}

function sanitizeRequest(request: HttpRequestRecord): void {
  request.headers = redactHeaders(request.headers);
  request.query = redactQuery(request.query);
  if (request.body) request.body = truncate(request.body, 1500);
}

function sanitizeResponse(response: HttpResponseRecord): void {
  response.headers = redactHeaders(response.headers);
  response.body = truncate(response.body, 1500);
}

function pathOnly(endpointKey: string): string {
  const idx = endpointKey.indexOf(' ');
  return idx >= 0 ? endpointKey.slice(idx + 1) : endpointKey;
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || a.endpoint.localeCompare(b.endpoint),
  );
}

export interface PrintOptions {
  verbose?: boolean;
}

export function printConsole(result: ScanResult, options: PrintOptions = {}): void {
  const c = result.counts;

  console.log(pc.bold(pc.cyan('Authzilla — authorization matrix scan')));
  console.log(`  target     ${result.target}`);
  console.log(`  endpoints  ${result.endpointCount}    roles: ${result.roles.join(', ')}`);
  console.log(
    `  tests      ${result.attempts.length}  ` +
      [
        pc.green(`pass ${c.pass}`),
        pc.red(`vuln ${c.vuln}`),
        pc.dim(`skipped ${c.skipped}`),
        pc.dim(`info ${c.info}`),
        pc.magenta(`unknown ${c.unknown}`),
        pc.yellow(`error ${c.error}`),
        pc.blue(`inconclusive ${c.inconclusive}`),
      ].join('  '),
  );

  const findings = sortFindings(result.findings);
  if (findings.length === 0) {
    console.log(`\n${pc.green('No access-control findings.')}`);
  } else {
    console.log(`\n${pc.bold(`Findings (${findings.length})`)}`);
    for (const finding of findings) {
      const tag = SEV_COLOR[finding.severity](finding.severity.toUpperCase().padEnd(8));
      const who = `actor=${finding.actor}` + (finding.owner ? ` owner=${finding.owner}` : '');
      const source = finding.policySource ? ` policy=${finding.policySource}` : '';
      console.log('');
      console.log(
        `${tag} ${pc.bold(finding.type)}  ${finding.method} ${pathOnly(finding.endpoint)}  ` +
          pc.dim(`${who} status=${finding.status}${source}`),
      );
      console.log(`         ${finding.message}`);
      console.log(
        pc.dim(
          `         repro: curl -s -X ${finding.method} '${finding.request.url}'   ` +
            `# attach credentials for role "${finding.actor}"`,
        ),
      );
      if (options.verbose) {
        console.log(pc.dim(`         response: ${truncate(finding.response.body, 400)}`));
      }
    }
  }

  if (result.warnings.length > 0) {
    console.log(`\n${pc.dim(`Notes (${result.warnings.length})`)}`);
    for (const warning of result.warnings.slice(0, 12)) console.log(pc.dim(`  - ${warning}`));
    if (result.warnings.length > 12) {
      console.log(pc.dim(`  … ${result.warnings.length - 12} more (see JSON report)`));
    }
  }
}

export function printMatrix(result: ScanResult): void {
  const roles = result.roles;
  const rows = new Map<string, Record<string, string>>();

  for (const attempt of result.attempts) {
    if (attempt.kind !== 'state' && attempt.kind !== 'bac') continue;
    const key = attempt.endpoint.key;
    const row = rows.get(key) ?? {};
    const status = attempt.response
      ? `${attempt.response.status}${
          isGraphQLDenied(attempt.endpoint, attempt.response.json) ? '!' : ''
        }`
      : attempt.error
        ? 'err'
        : 'skip';
    const previous = row[attempt.actor];
    if (previous === undefined || (previous === 'skip' && status !== 'skip')) {
      row[attempt.actor] = status;
    }
    rows.set(key, row);
  }

  const entries = [...rows.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  if (entries.length === 0) {
    console.log(pc.dim('\nNo matrix data (no state/deny probes produced attempts).'));
    return;
  }

  const roleWidth = Math.max(10, Math.min(16, Math.max(...roles.map(r => r.length)) + 2));
  const pathWidth = Math.min(62, Math.max(12, Math.max(...entries.map(([k]) => k.length))));
  const pad = (value: string, width: number): string =>
    value.length >= width ? value.slice(0, width - 1) + '…' : value.padEnd(width);

  console.log(
    `\n${pc.bold('Access matrix — HTTP status per role')} ` +
      pc.dim('(skip = id unavailable, err = transport error, ! = GraphQL error)'),
  );
  console.log(pc.dim(pad('ENDPOINT', pathWidth) + ' ' + roles.map(r => pad(r, roleWidth)).join('')));
  console.log(pc.dim('─'.repeat(pathWidth + 1 + roles.length * roleWidth)));

  for (const [key, row] of entries) {
    const cells = roles
      .map(role => {
        const value = row[role] ?? '·';
        const cell = pad(value, roleWidth);
        if (value === 'skip' || value === '·') return pc.dim(cell);
        if (value.endsWith('!')) return pc.yellow(cell);
        if (/^2\d\d$/.test(value)) return pc.green(cell);
        if (/^(401|403)$/.test(value)) return pc.dim(cell);
        if (value === 'err') return pc.red(cell);
        return pc.yellow(cell);
      })
      .join('');
    console.log(pad(key, pathWidth) + ' ' + cells);
  }
}

export interface ReportPaths {
  json: string;
  html?: string;
}

export function writeReports(
  result: ScanResult,
  outDir: string,
  options: { html?: boolean } = {},
): ReportPaths {
  const dir = path.resolve(outDir);
  mkdirSync(dir, { recursive: true });

  const sanitized = sanitizeResult(result);
  const stamp = nowStamp(new Date(result.finishedAt));
  const base = path.join(dir, `bac-report-${stamp}`);

  const jsonPath = `${base}.json`;
  writeFileSync(jsonPath, JSON.stringify(sanitized, null, 2), 'utf8');

  let htmlPath: string | undefined;
  if (options.html !== false) {
    htmlPath = `${base}.html`;
    writeFileSync(htmlPath, renderHtml(sanitized), 'utf8');
  }

  return { json: jsonPath, html: htmlPath };
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderHtml(result: ScanResult): string {
  const findings = sortFindings(result.findings);
  const severityCounts = findings.reduce<Record<string, number>>((acc, finding) => {
    acc[finding.severity] = (acc[finding.severity] ?? 0) + 1;
    return acc;
  }, {});

  const rows = findings
    .map(finding => {
      const evidence = escapeHtml(
        JSON.stringify(
          {
            request: finding.request,
            response: {
              status: finding.response.status,
              headers: finding.response.headers,
              body: truncate(finding.response.body, 2000),
            },
          },
          null,
          2,
        ),
      );
      const owner = finding.owner ? ` &rarr; ${escapeHtml(finding.owner)}` : '';
      return `<tr>
        <td><span class="badge ${finding.severity}">${finding.severity.toUpperCase()}</span></td>
        <td>${escapeHtml(finding.type)}</td>
        <td><code>${escapeHtml(finding.method)} ${escapeHtml(pathOnly(finding.endpoint))}</code></td>
        <td>${escapeHtml(finding.actor)}${owner}</td>
        <td class="num">${finding.status}</td>
        <td class="msg">${escapeHtml(finding.message)}
          ${finding.policySource ? `<div class="src">policy source: ${escapeHtml(finding.policySource)}</div>` : ''}
          ${finding.bypass ? `<div class="src">bypass: ${escapeHtml(finding.bypass.name)} &mdash; ${escapeHtml(finding.bypass.description)}</div>` : ''}
          <details><summary>evidence</summary><pre>${evidence}</pre></details>
        </td>
      </tr>`;
    })
    .join('\n');

  const empty = `<tr><td colspan="6" class="empty">No access-control findings.</td></tr>`;
  const c = result.counts;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Authzilla report — ${escapeHtml(result.target)}</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif; margin: 0; padding: 24px; background: #0f1115; color: #e6e6e6; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  .sub { color: #9aa0a6; font-size: 13px; margin-bottom: 20px; }
  .cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 20px; }
  .card { background: #171a21; border: 1px solid #262b36; border-radius: 10px; padding: 12px 16px; min-width: 120px; }
  .card .k { color: #9aa0a6; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
  .card .v { font-size: 22px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; background: #141821; border: 1px solid #262b36; border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 10px 12px; vertical-align: top; border-bottom: 1px solid #222836; font-size: 13px; }
  th { background: #1b2029; color: #b6bcc6; font-weight: 600; }
  tr:last-child td { border-bottom: none; }
  code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: .03em; }
  .badge.critical { background: #7f1d1d; color: #fecaca; }
  .badge.high { background: #7c2d12; color: #fed7aa; }
  .badge.medium { background: #713f12; color: #fde68a; }
  .badge.low { background: #1e3a5f; color: #bfdbfe; }
  .badge.info { background: #374151; color: #d1d5db; }
  .msg { max-width: 620px; line-height: 1.45; }
  .src { color: #93c5fd; font-size: 12px; margin-top: 4px; }
  details { margin-top: 8px; }
  summary { cursor: pointer; color: #93c5fd; font-size: 12px; }
  pre { white-space: pre-wrap; word-break: break-word; background: #0d1017; padding: 10px; border-radius: 8px; border: 1px solid #222836; margin: 8px 0 0; font-size: 11px; }
  .empty { text-align: center; color: #9aa0a6; padding: 24px; }
  .foot { color: #6b7280; font-size: 12px; margin-top: 18px; }
</style>
</head>
<body>
  <h1>Authzilla — authorization matrix report</h1>
  <div class="sub">Target <code>${escapeHtml(result.target)}</code> &middot; ${escapeHtml(result.startedAt)} &rarr; ${escapeHtml(result.finishedAt)}</div>
  <div class="cards">
    <div class="card"><div class="k">Endpoints</div><div class="v">${result.endpointCount}</div></div>
    <div class="card"><div class="k">Roles</div><div class="v">${result.roles.length}</div></div>
    <div class="card"><div class="k">Tests</div><div class="v">${result.attempts.length}</div></div>
    <div class="card"><div class="k">Passed</div><div class="v">${c.pass}</div></div>
    <div class="card"><div class="k">Findings</div><div class="v">${findings.length}</div></div>
    <div class="card"><div class="k">Critical</div><div class="v">${severityCounts.critical ?? 0}</div></div>
    <div class="card"><div class="k">High</div><div class="v">${severityCounts.high ?? 0}</div></div>
    <div class="card"><div class="k">Unknown policy</div><div class="v">${c.unknown}</div></div>
    <div class="card"><div class="k">Errors</div><div class="v">${result.errorCount}</div></div>
  </div>
  <table>
    <thead><tr><th>Severity</th><th>Type</th><th>Endpoint</th><th>Actor</th><th class="num">Status</th><th>Detail</th></tr></thead>
    <tbody>
      ${rows || empty}
    </tbody>
  </table>
  <div class="foot">Credentials are redacted in this report. Generated by Authzilla.</div>
</body>
</html>`;
}
