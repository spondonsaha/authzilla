import path from 'node:path';
import { extractEndpoints, loadBundledSpec } from './spec';
import { loadGraphQLEndpoints } from './graphql';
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
  }

  if (config.target.graphql) {
    endpoints.push(...loadGraphQLEndpoints(config.target.graphql, configDir));
    sources.push(`graphql:${config.target.graphql.endpoint}`);
  }

  if (endpoints.length === 0) {
    throw new Error('No endpoints found. Provide target.openapi or target.graphql.');
  }

  return { endpoints, source: sources.join(', ') };
}
