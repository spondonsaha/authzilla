import { readFileSync } from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { z } from 'zod';
import { ScanConfig } from './types';
import { normalizeObservedPayload } from './policy';
import {
  DEFAULT_BYPASS_HEADERS,
  DEFAULT_BYPASS_METHODS,
  DEFAULT_BYPASS_PATH_VARIANTS,
} from './bypass';
import { DEFAULT_DISCOVERY_PATHS } from './discovery';

const scalar = z.union([z.string(), z.number(), z.boolean()]);

const authSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('none') }),
  z.object({ type: z.literal('bearer'), token: z.string() }),
  z.object({
    type: z.literal('apiKey'),
    in: z.enum(['header', 'query']),
    name: z.string().min(1),
    value: z.string(),
  }),
  z.object({ type: z.literal('cookie'), cookies: z.record(z.string(), z.string()) }),
  z.object({ type: z.literal('basic'), username: z.string(), password: z.string() }),
]);

const roleSchema = z.object({
  auth: authSchema,
  headers: z.record(z.string(), z.string()).optional(),
});

const extractSchema = z.object({
  endpoint: z.string().optional(),
  operationId: z.string().optional(),
  name: z.string().min(1),
  jsonpath: z.string().min(1),
  scope: z.enum(['role', 'global']).optional(),
});

const policyRuleSchema = z.object({
  role: z.string().min(1),
  allow: z.array(z.string()).default([]),
  deny: z.array(z.string()).default([]),
});

const observedEventSchema = z.object({
  role: z.string().min(1),
  endpoint: z.string().optional(),
  method: z.string().optional(),
  path: z.string().optional(),
  url: z.string().optional(),
  status: z.union([z.number().int(), z.string()]).optional(),
});

const observedSchema = z.object({
  file: z.string().optional(),
  events: z.array(observedEventSchema).default([]),
  allowStatuses: z.array(z.number().int()).default([]),
  denyStatuses: z.array(z.number().int()).default([]),
});

const bypassSchema = z.object({
  enabled: z.boolean().default(false),
  pathVariants: z.array(z.string()).default(DEFAULT_BYPASS_PATH_VARIANTS),
  headers: z.record(z.string(), z.string()).default(DEFAULT_BYPASS_HEADERS),
  methods: z
    .array(z.enum(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']))
    .default(DEFAULT_BYPASS_METHODS),
  allowWrites: z.boolean().default(false),
});

const overrideSchema = z.object({
  body: z.unknown().optional(),
  query: z.record(z.string(), scalar).optional(),
  headers: z.record(z.string(), z.string()).optional(),
  path: z.record(z.string(), scalar).optional(),
  skip: z.boolean().optional(),
});

const resourceSchema = z.object({
  var: z.string().min(1),
  owner: z.string().min(1),
  value: scalar,
});

const graphqlSchema = z
  .object({
    endpoint: z.string().min(1).default('/graphql'),
    operations: z.string().min(1).optional(),
    document: z.string().min(1).optional(),
    variables: z.record(z.string(), z.record(z.string(), z.unknown())).default({}),
    introspection: z.boolean().default(false),
    headers: z.record(z.string(), z.string()).optional(),
    timeoutMs: z.number().int().positive().default(15000),
  })
  .refine(
    value =>
      value.operations !== undefined ||
      value.document !== undefined ||
      value.introspection === true,
    {
      message: 'graphql.operations, graphql.document, or graphql.introspection is required',
      path: ['operations'],
    },
  );

const discoverySchema = z.object({
  enabled: z.boolean().default(true),
  paths: z.array(z.string().min(1)).default(DEFAULT_DISCOVERY_PATHS),
  headers: z.record(z.string(), z.string()).optional(),
  timeoutMs: z.number().int().positive().default(5000),
});

const importSchema = z.object({
  type: z.enum(['har', 'postman']),
  path: z.string().min(1),
  role: z.string().min(1).optional(),
});

const schema = z.object({
  target: z
    .object({
      baseUrl: z.string().url(),
      openapi: z.string().min(1).optional(),
      graphql: graphqlSchema.optional(),
      discovery: discoverySchema.optional(),
      imports: z.array(importSchema).default([]),
    })
    .refine(
      value =>
        value.openapi !== undefined ||
        value.graphql !== undefined ||
        value.discovery?.enabled === true ||
        value.imports.length > 0,
      {
        message:
          'target needs openapi, graphql, discovery.enabled, or imports',
        path: ['openapi'],
      },
    ),
  roles: z.record(z.string(), roleSchema),
  policy: z
    .object({
      mode: z.enum(['authoritative', 'hybrid']).optional(),
      infer: z.enum(['none', 'safe', 'aggressive']).default('safe'),
      default: z.enum(['allow', 'deny', 'unknown']).default('deny'),
      rules: z.array(policyRuleSchema).default([]),
      observed: observedSchema.optional(),
      bypass: bypassSchema.optional(),
      denyStatuses: z.array(z.number().int()).default([401, 403, 404]),
      superRoles: z.array(z.string()).default([]),
      coverage: z.array(z.string()).default([]),
      bolaVars: z.array(z.string()).default([]),
    })
    .default({}),
  extract: z.array(extractSchema).default([]),
  inputs: z.record(z.string(), scalar).default({}),
  resources: z.array(resourceSchema).default([]),
  requests: z.record(z.string(), overrideSchema).default({}),
  defaults: z
    .object({
      timeoutMs: z.number().int().positive().default(15000),
      concurrency: z.number().int().positive().default(4),
      followRedirects: z.boolean().default(false),
    })
    .default({}),
});

export interface LoadedConfig {
  config: ScanConfig;
  configPath: string;
  configDir: string;
}

function resolveEnv<T>(value: T, missing: string[]): T {
  if (typeof value === 'string') {
    const replaced = value.replace(/\{\{\s*env:([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g, (_m, name: string) => {
      const v = process.env[name];
      if (v === undefined) {
        missing.push(name);
        return '';
      }
      return v;
    });
    return replaced as unknown as T;
  }
  if (Array.isArray(value)) {
    return value.map(v => resolveEnv(v, missing)) as unknown as T;
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = resolveEnv(v, missing);
    }
    return out as unknown as T;
  }
  return value;
}

export function loadConfig(configPath: string): LoadedConfig {
  const abs = path.resolve(configPath);
  let rawText: string;
  try {
    rawText = readFileSync(abs, 'utf8').replace(/^\uFEFF/, '');
  } catch {
    throw new Error(`Cannot read config file: ${abs}`);
  }

  let parsed: unknown;
  try {
    parsed = YAML.parse(rawText);
  } catch (e) {
    throw new Error(`Invalid YAML in ${abs}: ${(e as Error).message}`);
  }

  const missing: string[] = [];
  const resolved = resolveEnv(parsed, missing);
  if (missing.length > 0) {
    throw new Error(
      `Missing environment variable(s) referenced by config: ${[...new Set(missing)].join(', ')}`,
    );
  }

  const result = schema.safeParse(resolved);
  if (!result.success) {
    const issues = result.error.issues
      .map(i => `  - ${i.path.join('.') || '(root)'}: ${i.message}`)
      .join('\n');
    throw new Error(`Invalid scan config (${abs}):\n${issues}`);
  }

  const rawPolicy = (result.data as { policy?: { mode?: string; observed?: unknown } })
    .policy;
  const hasImports =
    Array.isArray((result.data as { target?: { imports?: unknown[] } }).target?.imports) &&
    ((result.data as { target?: { imports?: unknown[] } }).target?.imports?.length ?? 0) > 0;
  if (rawPolicy && !rawPolicy.mode) {
    rawPolicy.mode = rawPolicy.observed || hasImports ? 'hybrid' : 'authoritative';
  }

  const config = result.data as ScanConfig;
  const observed = config.policy.observed;
  if (observed) {
    const events = normalizeObservedPayload(observed.events, config.target.baseUrl);
    if (observed.file) {
      const observedPath = path.resolve(path.dirname(abs), observed.file);
      let raw: string;
      try {
        raw = readFileSync(observedPath, 'utf8');
      } catch {
        throw new Error(`Cannot read observed traffic file: ${observedPath}`);
      }
      let payload: unknown;
      try {
        const text = raw.replace(/^\uFEFF/, '');
        payload = /\.ya?ml$/i.test(observedPath) ? YAML.parse(text) : JSON.parse(text);
      } catch (error) {
        throw new Error(
          `Invalid observed traffic file (${observedPath}): ${(error as Error).message}`,
        );
      }
      events.push(...normalizeObservedPayload(payload, config.target.baseUrl));
    }
    observed.events = events;
  }

  return {
    config,
    configPath: abs,
    configDir: path.dirname(abs),
  };
}

