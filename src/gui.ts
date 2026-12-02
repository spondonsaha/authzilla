import { createReadStream, existsSync, readdirSync, statSync } from 'node:fs';
import {
  createServer,
  IncomingMessage,
  Server,
  ServerResponse,
} from 'node:http';
import path from 'node:path';
import { loadConfig } from './config';
import { extractEndpoints, loadBundledSpec } from './spec';
import { resolvePolicy } from './plan';
import { runScan } from './runner';
import { sanitizeResult, writeReports } from './report';
import {
  EndpointSpec,
  HttpRequestRecord,
  HttpResponseRecord,
  ScanResult,
  Scalar,
} from './types';
import { matchEndpointKey } from './utils';

export interface GuiOptions {
  host?: string;
  port?: number;
  configDir?: string;
  outDir?: string;
  webDir?: string;
}

interface ConfigEntry {
  name: string;
  path: string;
  relative: string;
}

interface PolicyRole {
  role: string;
  allowedCount: number;
  deniedCount: number;
  unknownCount: number;
}

interface PolicyEndpoint {
  key: string;
  method: string;
  path: string;
  summary?: string;
  allowedRoles: string[];
  unknownRoles: string[];
}

interface PolicyView {
  name: string;
  config: string;
  target: string;
  spec: string;
  mode: string;
  infer: string;
  defaultPolicy: string;
  bypassEnabled: boolean;
  endpointCount: number;
  coveredCount: number;
  coverage: string[];
  roles: PolicyRole[];
  endpoints: PolicyEndpoint[];
  unmatchedRules: string[];
  deniedToAll: string[];
}

interface CompactAttempt {
  id: string;
  kind: string;
  endpoint: string;
  actor: string;
  owner?: string;
  expected: string;
  policySource?: string;
  bypass?: string;
  outcome: string;
  note?: string;
  error?: string;
  status?: number;
  resourceVariable?: string;
  resourceValue?: Scalar;
  request?: HttpRequestRecord;
  response?: HttpResponseRecord;
}

interface CompactResult {
  startedAt: string;
  finishedAt: string;
  target: string;
  endpointCount: number;
  roles: string[];
  counts: Record<string, number>;
  errorCount: number;
  warnings: string[];
  findings: ScanResult['findings'];
  attempts: CompactAttempt[];
  reports?: { json?: string; html?: string };
}

type RunStatus = 'running' | 'completed' | 'failed';

interface RunRecord {
  id: string;
  status: RunStatus;
  startedAt: string;
  finishedAt?: string;
  updatedAt: string;
  config: string;
  logs: string[];
  error?: string;
  result?: CompactResult;
  reports?: { json?: string; html?: string };
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
};

function isFile(file: string): boolean {
  try {
    return statSync(file).isFile();
  } catch {
    return false;
  }
}

export function listConfigs(configDir: string): ConfigEntry[] {
  const dir = path.resolve(configDir);
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  return names
    .filter(name => /\.(ya?ml|json)$/i.test(name))
    .filter(name => !/permission-matrix.*\.json$/i.test(name))
    .map(name => path.join(dir, name))
    .filter(isFile)
    .map(file => ({
      name: path.basename(file),
      path: file,
      relative: path.relative(process.cwd(), file) || path.basename(file),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

function resolveConfig(value: string, configDir: string): ConfigEntry {
  const configs = listConfigs(configDir);
  const candidates = new Set([path.resolve(value), path.resolve(configDir, value)]);
  const entry = configs.find(item => candidates.has(path.resolve(item.path)));
  if (!entry) throw new HttpError(400, `Unknown config: ${value}`);
  return entry;
}

function resolveSpec(
  config: { target: { openapi: string } },
  configDir: string,
  override?: string,
): string {
  const source = override ?? config.target.openapi;
  if (/^https?:\/\//i.test(source)) return source;
  if (override) return path.resolve(source);
  return path.resolve(configDir, source);
}

function buildPolicyView(entry: ConfigEntry): Promise<PolicyView> {
  const { config, configDir } = loadConfig(entry.path);
  return loadBundledSpec(resolveSpec(config, configDir)).then(doc => {
    const endpoints = extractEndpoints(doc);
    const coverage = config.policy.coverage ?? [];
    const inScope =
      coverage.length > 0
        ? endpoints.filter(endpoint =>
            coverage.some(pattern => matchEndpointKey(pattern, endpoint.key)),
          )
        : endpoints;
    const roles = Object.keys(config.roles);
    const roleCounts = roles.map(role => {
      const decisions = inScope.map(endpoint => resolvePolicy(config, role, endpoint));
      return {
        role,
        allowedCount: decisions.filter(decision => decision.access === 'allow').length,
        deniedCount: decisions.filter(decision => decision.access === 'deny').length,
        unknownCount: decisions.filter(decision => decision.access === 'unknown').length,
      };
    });
    const endpointRows: PolicyEndpoint[] = inScope
      .map(endpoint => {
        const decisions = roles.map(role => ({
          role,
          access: resolvePolicy(config, role, endpoint).access,
        }));
        return {
          key: endpoint.key,
          method: endpoint.method.toUpperCase(),
          path: endpoint.pathTemplate,
          summary: endpoint.summary,
          allowedRoles: decisions
            .filter(decision => decision.access === 'allow')
            .map(decision => decision.role),
          unknownRoles: decisions
            .filter(decision => decision.access === 'unknown')
            .map(decision => decision.role),
        };
      })
      .sort((a, b) => a.key.localeCompare(b.key));

    const unmatchedRules: string[] = [];
    for (const rule of config.policy.rules) {
      for (const [kind, patterns] of [
        ['allow', rule.allow],
        ['deny', rule.deny ?? []],
      ] as const) {
        for (const pattern of patterns) {
          if (!endpoints.some(endpoint => matchEndpointKey(pattern, endpoint.key))) {
            unmatchedRules.push(`${rule.role}: ${kind} ${pattern}`);
          }
        }
      }
    }

    return {
      name: entry.name,
      config: entry.relative,
      target: config.target.baseUrl,
      spec: resolveSpec(config, configDir),
      mode: config.policy.mode,
      infer: config.policy.infer,
      defaultPolicy: config.policy.default,
      bypassEnabled: config.policy.bypass?.enabled === true,
      endpointCount: endpoints.length,
      coveredCount: inScope.length,
      coverage,
      roles: roleCounts,
      endpoints: endpointRows,
      unmatchedRules: [...new Set(unmatchedRules)].sort(),
      deniedToAll: endpointRows
        .filter(
          endpoint =>
            endpoint.allowedRoles.length === 0 && endpoint.unknownRoles.length === 0,
        )
        .map(endpoint => endpoint.key),
    };
  });
}

function compactResult(
  result: ScanResult,
  reports: { json?: string; html?: string },
): CompactResult {
  const sanitized = sanitizeResult(result);
  return {
    startedAt: sanitized.startedAt,
    finishedAt: sanitized.finishedAt,
    target: sanitized.target,
    endpointCount: sanitized.endpointCount,
    roles: sanitized.roles,
    counts: sanitized.counts,
    errorCount: sanitized.errorCount,
    warnings: sanitized.warnings,
    findings: sanitized.findings,
    attempts: sanitized.attempts.map(attempt => ({
      id: attempt.id,
      kind: attempt.kind,
      endpoint: attempt.endpoint.key,
      actor: attempt.actor,
      owner: attempt.owner,
      expected: attempt.expected,
      policySource: attempt.policySource,
      bypass: attempt.bypass?.name,
      outcome: attempt.outcome,
      note: attempt.note,
      error: attempt.error,
      status: attempt.response?.status,
      resourceVariable: attempt.resourceVariable,
      resourceValue: attempt.resourceValue,
      request: attempt.request,
      response: attempt.response,
    })),
    reports,
  };
}

function normalizeOutDir(value: unknown, fallback: string): string {
  const raw = typeof value === 'string' && value.trim() ? value.trim() : fallback;
  const resolved = path.resolve(raw);
  const rel = path.relative(process.cwd(), resolved);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new HttpError(400, 'Output directory must be inside the working directory.');
  }
  return resolved;
}

function normalizeStrings(value: unknown, max = 200): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value
    .filter((item): item is string => typeof item === 'string')
    .map(item => item.trim())
    .filter(Boolean)
    .slice(0, max);
}

function json(res: ServerResponse, status: number, value: unknown): void {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
  });
  res.end(body);
}

function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let data = '';
    req.setEncoding('utf8');
    req.on('data', chunk => {
      data += chunk;
      if (data.length > 1_000_000) {
        reject(new HttpError(413, 'Request body is too large.'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!data.trim()) return resolve({});
      try {
        const parsed = JSON.parse(data);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return reject(new HttpError(400, 'JSON body must be an object.'));
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(new HttpError(400, 'Invalid JSON body.'));
      }
    });
    req.on('error', reject);
  });
}

function originAllowed(req: IncomingMessage, port: number): boolean {
  const origin = req.headers.origin;
  if (!origin) return true;
  const allowed = new Set([`http://127.0.0.1:${port}`, `http://localhost:${port}`]);
  return allowed.has(origin);
}

export async function startGui(
  options: GuiOptions = {},
): Promise<{ server: Server; url: string; port: number }> {
  const host = options.host ?? '127.0.0.1';
  const configDir = path.resolve(options.configDir ?? process.cwd());
  const defaultOutDir = path.resolve(options.outDir ?? 'reports/gui');
  const webDir = options.webDir ?? path.resolve(__dirname, '..', 'web');
  const runs = new Map<string, RunRecord>();
  let activeRun: string | undefined;
  let sequence = 0;
  let boundPort = options.port ?? 4700;

  const staticFiles = new Map([
    ['/', 'index.html'],
    ['/index.html', 'index.html'],
    ['/app.js', 'app.js'],
    ['/style.css', 'style.css'],
  ]);

  const server = createServer((req, res) => {
    void (async () => {
      try {
        if (!originAllowed(req, boundPort)) {
          throw new HttpError(403, 'Cross-origin requests are not allowed.');
        }
        const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
        const pathname = url.pathname;

        if (req.method === 'GET' && staticFiles.has(pathname)) {
          const file = path.join(webDir, staticFiles.get(pathname)!);
          if (!isFile(file)) throw new HttpError(404, 'Not found.');
          res.writeHead(200, {
            'content-type': MIME[path.extname(file)] ?? 'application/octet-stream',
            'cache-control': 'no-store',
          });
          createReadStream(file).pipe(res);
          return;
        }

        if (req.method === 'GET' && pathname === '/api/configs') {
          json(res, 200, {
            configDir,
            outDir: path.relative(process.cwd(), defaultOutDir) || '.',
            configs: listConfigs(configDir),
          });
          return;
        }

        if (req.method === 'GET' && pathname === '/api/policy') {
          const configName = url.searchParams.get('config');
          if (!configName) throw new HttpError(400, 'Missing config query parameter.');
          const entry = resolveConfig(configName, configDir);
          const policy = await buildPolicyView(entry);
          json(res, 200, policy);
          return;
        }

        if (req.method === 'POST' && pathname === '/api/scan') {
          const body = await readJson(req);
          if (activeRun) {
            const active = runs.get(activeRun);
            if (active?.status === 'running') {
              throw new HttpError(409, `A scan is already running (${active.id}).`);
            }
          }

          const configName = typeof body.config === 'string' ? body.config : '';
          if (!configName) throw new HttpError(400, 'Missing config.');
          const entry = resolveConfig(configName, configDir);
          const safe = body.safe !== false;
          const bola = body.bola === true;
          const bypassWrites = body.bypassWrites === true;
          const bypass = body.bypass === true || bypassWrites;
          const dryRun = body.dryRun === true;
          const confirmWrites = body.confirmWrites === true;
          if (!safe && !confirmWrites) {
            throw new HttpError(
              400,
              'Safe mode is off. Confirm that write requests are intentional (confirmWrites=true).',
            );
          }
          if (bypassWrites && safe) {
            throw new HttpError(400, 'Bypass write probes require safe mode off.');
          }

          const roles = normalizeStrings(body.roles);
          const only = normalizeStrings(body.only);
          const outDir = normalizeOutDir(body.outDir, defaultOutDir);
          sequence += 1;
          const id = `R-${Date.now().toString(36)}-${sequence}`;
          const record: RunRecord = {
            id,
            status: 'running',
            startedAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
            config: entry.relative,
            logs: [],
          };
          runs.set(id, record);
          activeRun = id;
          const pushLog = (message: string): void => {
            record.logs.push(message);
            record.updatedAt = new Date().toISOString();
            if (record.logs.length > 2000) record.logs.splice(0, record.logs.length - 2000);
          };
          pushLog(
            `start ${entry.relative}  safe=${safe}  bola=${bola}  bypass=${bypass}  ` +
              `bypassWrites=${bypassWrites}  dryRun=${dryRun}`,
          );

          void (async () => {
            try {
              const { config, configDir: entryDir } = loadConfig(entry.path);
              const doc = await loadBundledSpec(resolveSpec(config, entryDir));
              const endpoints = extractEndpoints(doc);
              pushLog(`loaded ${endpoints.length} endpoint(s) from ${resolveSpec(config, entryDir)}`);

              const result = await runScan(config, endpoints, {
                only,
                roles,
                dryRun,
                safe,
                bola,
                bypass,
                bypassWrites,
                onProgress: message => pushLog(message),
              });
              pushLog(
                `finished  tests=${result.attempts.length}  pass=${result.counts.pass}  ` +
                  `vuln=${result.counts.vuln}  skipped=${result.counts.skipped}  ` +
                  `error=${result.counts.error}`,
              );
              const reports = writeReports(result, outDir, { html: true });
              record.reports = reports;
              record.result = compactResult(result, reports);
              record.status = 'completed';
            } catch (error) {
              record.status = 'failed';
              record.error = (error as Error).message;
              pushLog(`error: ${record.error}`);
            } finally {
              record.finishedAt = new Date().toISOString();
              record.updatedAt = record.finishedAt;
              if (activeRun === id) activeRun = undefined;
            }
          })();

          json(res, 202, { id });
          return;
        }

        const runMatch = /^\/api\/run\/([^/]+)$/.exec(pathname);
        if (req.method === 'GET' && runMatch) {
          const record = runs.get(runMatch[1]);
          if (!record) throw new HttpError(404, 'Run not found.');
          json(res, 200, record);
          return;
        }

        const reportMatch = /^\/api\/run\/([^/]+)\/(report\.(json|html))$/.exec(pathname);
        if (req.method === 'GET' && reportMatch) {
          const record = runs.get(reportMatch[1]);
          if (!record) throw new HttpError(404, 'Run not found.');
          if (!record.reports) throw new HttpError(409, 'Report is not ready yet.');
          const file =
            reportMatch[2] === 'report.json' ? record.reports.json : record.reports.html;
          if (!file || !isFile(file)) throw new HttpError(404, 'Report file not found.');
          res.writeHead(200, {
            'content-type': MIME[path.extname(file)] ?? 'application/octet-stream',
            'content-disposition': `attachment; filename="${path.basename(file)}"`,
            'cache-control': 'no-store',
          });
          createReadStream(file).pipe(res);
          return;
        }

        throw new HttpError(404, 'Not found.');
      } catch (error) {
        if (res.headersSent) {
          res.destroy();
          return;
        }
        const status = error instanceof HttpError ? error.status : 500;
        json(res, status, { error: (error as Error).message });
      }
    })();
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 4700, host, () => resolve());
  });
  const address = server.address();
  if (address && typeof address === 'object') boundPort = address.port;
  const url = `http://${host}:${boundPort}`;
  return { server, url, port: boundPort };
}

