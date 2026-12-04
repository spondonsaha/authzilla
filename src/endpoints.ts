import path from 'node:path';
import { extractEndpoints, loadBundledSpec } from './spec';
import { loadGraphQLEndpoints } from './graphql';
import { discoverOpenApiSpecs } from './discovery';
import { loadImports } from './importers';
import { EndpointSpec, ScanConfig } from './types';

export interface LoadedEndpoints {
  endpoints: EndpointSpec[];
  source: string;
}

function resolveSpec(source: string, configDir: string, override: boolean): string {
  if (/^https?:\/\//i.test(source)) return source;
  return override ? path.resolve(source) : path.resolve(configDir, source);
}

export async function loadEndpoints(
  config: ScanConfig,
  configDir: string,
  specOverride?: string,
): Promise<LoadedEndpoints> {
  const endpoints: EndpointSpec[] = [];
  const sources: string[] = [];

  const openapi = specOverride ?? config.target.openapi;
  if (openapi) {
    const source = resolveSpec(openapi, configDir, specOverride !== undefined);
    const doc = await loadBundledSpec(source);
    endpoints.push(...extractEndpoints(doc));
    sources.push(source);
  } else if (config.target.discovery?.enabled) {
    const found = await discoverOpenApiSpecs(config.target.baseUrl, config.target.discovery);
    if (found.length > 0) {
      endpoints.push(...extractEndpoints(found[0].document));
      sources.push(found[0].url);
    }
  }

  if (config.target.graphql) {
    endpoints.push(
      ...(await loadGraphQLEndpoints(
        config.target.graphql,
        configDir,
        config.target.baseUrl,
      )),
    );
    sources.push(`graphql:${config.target.graphql.endpoint}`);
  }

  const imported = loadImports(config, configDir);
  if (imported.endpoints.length > 0) {
    endpoints.push(...imported.endpoints);
    sources.push(`imports(${imported.endpoints.length} endpoint(s))`);
  }
  if (imported.events.length > 0) {
    const observed =
      config.policy.observed ??
      {
        events: [],
        allowStatuses: [],
        denyStatuses: [],
      };
    observed.events.push(...imported.events);
    config.policy.observed = observed;
  }
  for (const [name, value] of Object.entries(imported.inputs)) {
    if (!(name in config.inputs)) config.inputs[name] = value;
  }

  const unique = new Map<string, EndpointSpec>();
  for (const endpoint of endpoints) {
    if (!unique.has(endpoint.key)) unique.set(endpoint.key, endpoint);
  }
  const result = [...unique.values()].sort((a, b) => a.key.localeCompare(b.key));

  if (result.length === 0) {
    throw new Error(
      'No endpoints found. Provide target.openapi, target.graphql, target.discovery, or target.imports.',
    );
  }

  return { endpoints: result, source: sources.join(', ') };
}
