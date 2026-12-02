#!/usr/bin/env node
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import pc from 'picocolors';
import { loadConfig } from './config';
import { extractEndpoints, loadBundledSpec } from './spec';
import { runScan } from './runner';
import { printConsole, printMatrix, sanitizeResult, writeReports } from './report';
import { resolvePolicy } from './plan';
import { matchEndpointKey } from './utils';

const program = new Command();

program
  .name('authzilla')
  .description(
    'Authorization (BAC/BOLA) test-matrix engine for OpenAPI APIs. Load role credentials once, ' +
      'probe every endpoint across roles, chain response values, and report access-control failures.',
  )
  .version('0.1.0');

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

program
  .command('run')
  .description('Run the authorization matrix scan')
  .option('-c, --config <file>', 'scan config file (YAML/JSON)', 'scan.config.yaml')
  .option('-s, --spec <file>', 'override OpenAPI spec path or URL')
  .option('-o, --out <dir>', 'report output directory', 'reports')
  .option('--only <patterns...>', 'only endpoints matching method/path/key')
  .option('--roles <roles...>', 'only these roles')
  .option('--concurrency <n>', 'max concurrent requests', (v: string) => parseInt(v, 10))
  .option('--timeout <ms>', 'request timeout in milliseconds', (v: string) => parseInt(v, 10))
  .option('--dry-run', 'build the plan without sending requests')
  .option('--safe', 'skip state-changing methods during deny/BOLA probes')
  .option('--no-bola', 'skip horizontal BOLA probes')
  .option('--bypass', 'retry deny-expected endpoints with path/header bypass variants')
  .option(
    '--bypass-writes',
    'include state-changing endpoints in bypass probes (requires safe mode off)',
  )
  .option('--matrix', 'print a role x endpoint access matrix after the scan')
  .option('--json', 'emit JSON to stdout instead of the console table')
  .option('--no-html', 'do not write an HTML report')
  .option(
    '--record-observed <file>',
    'record successful state probes and denied probes as observed traffic for later hybrid runs',
  )
  .option('--verbose', 'verbose progress and evidence')
  .action(async (options: any) => {
    try {
      if (options.bypassWrites && options.safe) {
        throw new Error('--bypass-writes cannot be combined with --safe.');
      }

      const { config, configDir } = loadConfig(options.config);
      const doc = await loadBundledSpec(resolveSpec(config, configDir, options.spec));
      const endpoints = extractEndpoints(doc);

      const result = await runScan(config, endpoints, {
        only: options.only,
        roles: options.roles,
        dryRun: !!options.dryRun,
        safe: !!options.safe,
        bola: options.bola !== false,
        bypass: !!options.bypass || !!options.bypassWrites,
        bypassWrites: !!options.bypassWrites,
        concurrency: Number.isFinite(options.concurrency) ? options.concurrency : undefined,
        timeoutMs: Number.isFinite(options.timeout) ? options.timeout : undefined,
        verbose: !!options.verbose,
        onProgress: options.verbose
          ? message => process.stderr.write(pc.dim(`  ${message}\n`))
          : undefined,
      });

      let observedPath: string | undefined;
      if (options.recordObserved) {
        observedPath = path.resolve(options.recordObserved);
        const events = result.attempts
          .filter(attempt => {
            if (attempt.kind === 'bola' || attempt.kind === 'bypass' || !attempt.response) {
              return false;
            }
            const status = attempt.response.status;
            const stateSuccess = attempt.kind === 'state' && status >= 200 && status < 300;
            const observedDenial = config.policy.denyStatuses.includes(status);
            return stateSuccess || observedDenial;
          })
          .map(attempt => ({
            role: attempt.actor,
            endpoint: attempt.endpoint.key,
            method: attempt.endpoint.method.toUpperCase(),
            path: attempt.endpoint.pathTemplate,
            status: attempt.response!.status,
          }));
        mkdirSync(path.dirname(observedPath), { recursive: true });
        writeFileSync(
          observedPath,
          JSON.stringify(
            {
              generatedAt: new Date().toISOString(),
              target: result.target,
              warning:
                'Observed traffic is evidence, not authorization policy. ' +
                'Only successful setup/state probes and denied probes were recorded; ' +
                'successful deny-probes are omitted because they may be vulnerabilities.',
              events,
            },
            null,
            2,
          ),
          'utf8',
        );
      }

      const paths = writeReports(result, options.out, { html: options.html !== false });

      if (observedPath) {
        process.stderr.write(pc.dim(`Observed traffic: ${observedPath}\n`));
      }

      if (options.json) {
        process.stdout.write(JSON.stringify(sanitizeResult(result), null, 2) + '\n');
        process.stderr.write(
          `\nJSON report: ${paths.json}` + (paths.html ? `\nHTML report: ${paths.html}` : '') + '\n',
        );
      } else {
        printConsole(result, { verbose: !!options.verbose });
        if (options.matrix) printMatrix(result);
        process.stdout.write(
          `\nReports written:\n  JSON: ${paths.json}` +
            (paths.html ? `\n  HTML: ${paths.html}` : '') +
            '\n',
        );
      }

      if (result.findings.length > 0) process.exitCode = 2;
    } catch (error) {
      process.stderr.write(pc.red(`Error: ${(error as Error).message}\n`));
      process.exitCode = 1;
    }
  });

program
  .command('gui')
  .description('Start the local web dashboard for selecting configs and running scans')
  .option('-p, --port <n>', 'HTTP port (use 0 for an ephemeral port)', '4700')
  .option('--host <host>', 'bind address', '127.0.0.1')
  .option('-d, --config-dir <dir>', 'directory containing scan config files', '.')
  .option('-o, --out <dir>', 'default report output directory', 'reports/gui')
  .action(async (options: any) => {
    try {
      const port = Number.parseInt(options.port, 10);
      if (!Number.isFinite(port) || port < 0 || port > 65535) {
        throw new Error(`Invalid port: ${options.port}`);
      }
      const { startGui } = await import('./gui');
      const { url } = await startGui({
        host: options.host,
        port,
        configDir: options.configDir,
        outDir: options.out,
      });
      console.log(pc.cyan(`Authzilla GUI: ${url}`));
      console.log(pc.dim('Press Ctrl+C to stop the server.'));
    } catch (error) {
      process.stderr.write(pc.red(`Error: ${(error as Error).message}\n`));
      process.exitCode = 1;
    }
  });

program
  .command('validate')
  .description('Load config + spec, show policy coverage, and report unmatched rules (no requests sent)')
  .option('-c, --config <file>', 'scan config file (YAML/JSON)', 'scan.config.yaml')
  .option('-s, --spec <file>', 'override OpenAPI spec path or URL')
  .action(async (options: any) => {
    try {
      const { config, configDir } = loadConfig(options.config);
      const doc = await loadBundledSpec(resolveSpec(config, configDir, options.spec));
      const endpoints = extractEndpoints(doc);
      const roles = Object.keys(config.roles);

      console.log(pc.bold(`Config: ${path.resolve(options.config)}`));
      console.log(pc.bold(`Spec:   ${resolveSpec(config, configDir, options.spec)}`));
      console.log(`Endpoints: ${endpoints.length}   Roles: ${roles.length}   Base URL: ${config.target.baseUrl}`);

      const coverage = config.policy.coverage ?? [];
      const inScope =
        coverage.length > 0
          ? endpoints.filter(e => coverage.some(pattern => matchEndpointKey(pattern, e.key)))
          : endpoints;
      console.log(
        `Coverage: ${coverage.length} pattern(s) -> ${inScope.length}/${endpoints.length} endpoint(s)` +
          (coverage.length > 0 && inScope.length < endpoints.length
            ? pc.dim(` (${endpoints.length - inScope.length} outside policy, not tested)`)
            : ''),
      );
      const bypass = config.policy.bypass;
      console.log(
        `Policy:   mode=${config.policy.mode}  infer=${config.policy.infer}  ` +
          `default=${config.policy.default}  observed=${config.policy.observed?.events.length ?? 0} event(s)  ` +
          `bypass=${bypass?.enabled ? 'on' : 'off'}${bypass?.allowWrites ? ' (writes)' : ''}\n`,
      );

      let totalUnknown = 0;
      for (const role of roles) {
        const decisions = inScope.map(endpoint => ({
          endpoint,
          decision: resolvePolicy(config, role, endpoint),
        }));
        const allow = decisions.filter(item => item.decision.access === 'allow');
        const deny = decisions.filter(item => item.decision.access === 'deny');
        const unknown = decisions.filter(item => item.decision.access === 'unknown');
        totalUnknown += unknown.length;

        console.log(
          pc.cyan(
            `${role}: ${allow.length} allowed, ${deny.length} denied, ${unknown.length} unknown`,
          ),
        );
        const sources = allow.reduce<Record<string, number>>((acc, item) => {
          acc[item.decision.source] = (acc[item.decision.source] ?? 0) + 1;
          return acc;
        }, {});
        const sourceText = Object.entries(sources)
          .map(([source, count]) => `${source}=${count}`)
          .join(' ');
        if (sourceText) console.log(pc.dim(`  allow sources: ${sourceText}`));
        for (const item of allow) {
          console.log(pc.dim(`  ${item.endpoint.key}  [${item.decision.source}]`));
        }
      }

      const unmatched: string[] = [];
      for (const rule of config.policy.rules) {
        for (const [kind, patterns] of [
          ['allow', rule.allow],
          ['deny', rule.deny ?? []],
        ] as const) {
          for (const pattern of patterns) {
            if (!endpoints.some(endpoint => matchEndpointKey(pattern, endpoint.key))) {
              unmatched.push(`${rule.role}: ${kind} ${pattern}`);
            }
          }
        }
      }

      if (unmatched.length > 0) {
        console.log(`\n${pc.yellow('Policy entries that match no endpoint:')}`);
        for (const entry of unmatched) console.log(pc.yellow(`  - ${entry}`));
      } else {
        console.log(`\n${pc.green('All policy entries match at least one endpoint.')}`);
      }

      const uncovered = inScope.filter(endpoint =>
        roles.every(role => resolvePolicy(config, role, endpoint).access === 'deny'),
      );
      if (uncovered.length > 0) {
        console.log(`\n${pc.dim(`Endpoints denied to every role (${uncovered.length}):`)}`);
        for (const endpoint of uncovered) console.log(pc.dim(`  ${endpoint.key}`));
      }

      if (totalUnknown > 0) {
        console.log(
          `\n${pc.magenta(`${totalUnknown} role/endpoint pair(s) have no policy decision.`)}`,
        );
        console.log(
          pc.dim('Add a manual rule, observed traffic, or set policy.default to allow/deny.'),
        );
      }
    } catch (error) {
      process.stderr.write(pc.red(`Error: ${(error as Error).message}\n`));
      process.exitCode = 1;
    }
  });

program.parseAsync(process.argv).catch(error => {
  process.stderr.write(pc.red(`Error: ${(error as Error).message}\n`));
  process.exitCode = 1;
});


