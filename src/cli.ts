#!/usr/bin/env node
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import pc from 'picocolors';
import { loadConfig } from './config';
import { loadEndpoints } from './endpoints';
import { discoverOpenApiSpecs, DEFAULT_DISCOVERY_PATHS } from './discovery';
import { importHar, importPostman } from './importers';
import { runScan } from './runner';
import { printConsole, printMatrix, sanitizeResult, writeReports } from './report';
import { resolvePolicy } from './plan';
import { matchEndpointKey } from './utils';

const program = new Command();

program
  .name('authzilla')
  .description(
    'Authorization (BAC/BOLA) test-matrix engine for OpenAPI and GraphQL APIs. Load role credentials once, ' +
      'probe every endpoint across roles, chain response values, and report access-control failures.',
  )
  .version('0.1.0');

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
  .option('--bypass', 'retry deny-expected endpoints with path/header/method bypass variants')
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
      const { endpoints } = await loadEndpoints(config, configDir, options.spec);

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
  .command('discover')
  .description('Probe common OpenAPI locations without running a scan')
  .option('-c, --config <file>', 'scan config file (YAML/JSON)', 'scan.config.yaml')
  .option('--path <paths...>', 'spec paths to probe instead of the configured defaults')
  .option('--timeout <ms>', 'per-request timeout in milliseconds', (v: string) => parseInt(v, 10))
  .option('--json', 'emit JSON to stdout')
  .action(async (options: any) => {
    try {
      const { config } = loadConfig(options.config);
      const paths =
        Array.isArray(options.path) && options.path.length > 0
          ? options.path
          : config.target.discovery?.paths ?? DEFAULT_DISCOVERY_PATHS;
      const found = await discoverOpenApiSpecs(config.target.baseUrl, {
        paths,
        headers: config.target.discovery?.headers,
        timeoutMs: Number.isFinite(options.timeout)
          ? options.timeout
          : config.target.discovery?.timeoutMs ?? 5000,
      });

      const summary = found.map(item => ({
        path: item.path,
        url: item.url,
        version:
          typeof item.document.openapi === 'string'
            ? `OpenAPI ${item.document.openapi}`
            : `Swagger ${String(item.document.swagger)}`,
      }));
      if (options.json) {
        process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
      } else if (summary.length === 0) {
        process.stdout.write(`No OpenAPI document found for ${config.target.baseUrl}\n`);
      } else {
        process.stdout.write(`Discovered ${summary.length} OpenAPI document(s):\n`);
        for (const item of summary) {
          process.stdout.write(`  ${item.path}  ${item.version}  ${item.url}\n`);
        }
      }
      if (summary.length === 0) process.exitCode = 1;
    } catch (error) {
      process.stderr.write(pc.red(`Error: ${(error as Error).message}\n`));
      process.exitCode = 1;
    }
  });

program
  .command('import')
  .description('Extract endpoints, observed traffic, and starter variables from HAR or Postman')
  .requiredOption('--type <type>', 'import format: har or postman')
  .requiredOption('--file <file>', 'HAR or Postman collection JSON file')
  .option('-c, --config <file>', 'scan config used for baseUrl and role defaults')
  .option('--base-url <url>', 'base URL used to strip path prefixes')
  .option('--role <role>', 'role name attached to observed traffic')
  .option('--out <file>', 'write the imported data as JSON')
  .option('--json', 'emit JSON to stdout')
  .action(async (options: any) => {
    try {
      const type = String(options.type).toLowerCase();
      if (type !== 'har' && type !== 'postman') {
        throw new Error('--type must be har or postman.');
      }
      let baseUrl = options.baseUrl as string | undefined;
      let role = options.role as string | undefined;
      if (options.config) {
        const { config } = loadConfig(options.config);
        baseUrl = baseUrl ?? config.target.baseUrl;
        role = role ?? Object.keys(config.roles)[0];
      }
      if (!baseUrl) throw new Error('Provide --config or --base-url.');
      if (!role) role = 'imported';

      const file = path.resolve(options.file);
      const result =
        type === 'har'
          ? importHar(file, baseUrl, role)
          : importPostman(file, baseUrl, role);

      if (options.out) {
        const outPath = path.resolve(options.out);
        mkdirSync(path.dirname(outPath), { recursive: true });
        writeFileSync(
          outPath,
          JSON.stringify(
            {
              generatedAt: new Date().toISOString(),
              target: baseUrl,
              role,
              endpoints: result.endpoints,
              observed: { events: result.events },
              inputs: result.inputs,
            },
            null,
            2,
          ),
          'utf8',
        );
      }

      if (options.json) {
        process.stdout.write(
          JSON.stringify(
            {
              endpoints: result.endpoints,
              events: result.events,
              inputs: result.inputs,
            },
            null,
            2,
          ) + '\n',
        );
      } else {
        process.stdout.write(
          `Imported ${result.endpoints.length} endpoint(s), ${result.events.length} observed event(s), ` +
            `${Object.keys(result.inputs).length} starter variable(s) as role "${role}".\n`,
        );
        for (const endpoint of result.endpoints) process.stdout.write(`  ${endpoint.key}\n`);
        const inputNames = Object.keys(result.inputs);
        if (inputNames.length > 0) {
          process.stdout.write(`Starter variables: ${inputNames.join(', ')}\n`);
        }
      }
      if (options.out) process.stderr.write(pc.dim(`Imported data: ${path.resolve(options.out)}\n`));
    } catch (error) {
      process.stderr.write(pc.red(`Error: ${(error as Error).message}\n`));
      process.exitCode = 1;
    }
  });

program
  .command('validate')
  .description(
    'Load config + endpoints, show policy coverage, and report unmatched rules (no scan probes)',
  )
  .option('-c, --config <file>', 'scan config file (YAML/JSON)', 'scan.config.yaml')
  .option('-s, --spec <file>', 'override OpenAPI spec path or URL')
  .action(async (options: any) => {
    try {
      const { config, configDir } = loadConfig(options.config);
      const { endpoints, source } = await loadEndpoints(config, configDir, options.spec);
      const roles = Object.keys(config.roles);

      console.log(pc.bold(`Config: ${path.resolve(options.config)}`));
      console.log(pc.bold(`Spec:   ${source}`));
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


