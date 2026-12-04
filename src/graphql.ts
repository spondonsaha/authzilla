import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  GraphQLField,
  GraphQLInputType,
  GraphQLSchema,
  IntrospectionQuery,
  Kind,
  OperationDefinitionNode,
  TypeNode,
  buildClientSchema,
  getIntrospectionQuery,
  getNamedType,
  isEnumType,
  isInputObjectType,
  isInterfaceType,
  isListType,
  isNonNullType,
  isObjectType,
  isScalarType,
  isUnionType,
  parse,
  print,
  valueFromASTUntyped,
} from 'graphql';
import { EndpointSpec, GraphQLTargetConfig } from './types';

interface GraphQLVariable {
  name: string;
  type: string;
  defaultValue?: unknown;
}

export interface ParsedGraphQLOperation {
  name?: string;
  type: 'query' | 'mutation' | 'subscription';
  variables: GraphQLVariable[];
}

function defaultForType(type: TypeNode): unknown {
  switch (type.kind) {
    case Kind.NON_NULL_TYPE:
      return defaultForType(type.type);
    case Kind.LIST_TYPE:
      return [];
    case Kind.NAMED_TYPE:
      switch (type.name.value) {
        case 'ID':
          return '1';
        case 'String':
          return 'string';
        case 'Int':
        case 'Float':
          return 0;
        case 'Boolean':
          return true;
        default:
          return {};
      }
  }
}

function readOperation(definition: OperationDefinitionNode): ParsedGraphQLOperation {
  return {
    name: definition.name?.value,
    type: definition.operation,
    variables: (definition.variableDefinitions ?? []).map(variable => ({
      name: variable.variable.name.value,
      type: print(variable.type),
      defaultValue:
        variable.defaultValue !== undefined
          ? valueFromASTUntyped(variable.defaultValue)
          : defaultForType(variable.type),
    })),
  };
}

export function parseGraphQLOperations(document: string): ParsedGraphQLOperation[] {
  const ast = parse(document);
  return ast.definitions
    .filter(
      (definition): definition is OperationDefinitionNode =>
        definition.kind === Kind.OPERATION_DEFINITION,
    )
    .map(readOperation);
}

function defaultVariables(operation: ParsedGraphQLOperation): Record<string, unknown> {
  const variables: Record<string, unknown> = {};
  for (const variable of operation.variables) variables[variable.name] = variable.defaultValue;
  return variables;
}

function endpointPath(endpoint: string): string {
  const trimmed = endpoint.trim();
  if (!trimmed) return '/graphql';
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

export function buildGraphQLEndpoints(
  document: string,
  config: Pick<GraphQLTargetConfig, 'endpoint' | 'variables'>,
): EndpointSpec[] {
  const operations = parseGraphQLOperations(document).filter(
    operation => operation.type !== 'subscription',
  );
  if (operations.length === 0) {
    throw new Error('GraphQL document contains no query or mutation operations.');
  }

  const pathTemplate = endpointPath(config.endpoint);
  const configured = config.variables ?? {};
  const usedNames = new Set<string>();
  const endpoints: EndpointSpec[] = [];

  for (const [index, operation] of operations.entries()) {
    let name = operation.name;
    if (!name) {
      name = index === 0 ? 'anonymous' : `anonymous-${index + 1}`;
    }
    let uniqueName = name;
    let suffix = 2;
    while (usedNames.has(uniqueName)) {
      uniqueName = `${name}-${suffix}`;
      suffix += 1;
    }
    usedNames.add(uniqueName);

    const variables = {
      ...defaultVariables(operation),
      ...(configured['*'] ?? {}),
      ...(configured[uniqueName] ?? {}),
    };

    const body: Record<string, unknown> = { query: document };
    if (operation.name) body.operationName = operation.name;
    if (Object.keys(variables).length > 0) body.variables = variables;

    endpoints.push({
      key: `POST ${pathTemplate}#${uniqueName}`,
      method: 'post',
      pathTemplate,
      operationId: uniqueName,
      summary: `GraphQL ${operation.type} ${uniqueName}`,
      pathParams: [],
      queryParams: [],
      headerParams: [],
      bodyContentType: 'application/json',
      bodyExample: body,
      graphql: {
        operationName: operation.name,
        operationType: operation.type,
        document,
      },
    });
  }

  endpoints.sort((a, b) => a.key.localeCompare(b.key));
  return endpoints;
}

function defaultValueForInput(type: GraphQLInputType, seen: Set<string> = new Set()): unknown {
  if (isNonNullType(type)) return defaultValueForInput(type.ofType, seen);
  if (isListType(type)) return [];
  if (isScalarType(type)) {
    switch (type.name) {
      case 'ID':
        return '1';
      case 'String':
        return 'string';
      case 'Int':
      case 'Float':
        return 0;
      case 'Boolean':
        return true;
      default:
        return 'string';
    }
  }
  if (isEnumType(type)) return type.getValues()[0]?.value;
  if (isInputObjectType(type)) {
    if (seen.has(type.name)) return {};
    const next = new Set(seen);
    next.add(type.name);
    const out: Record<string, unknown> = {};
    for (const field of Object.values(type.getFields())) {
      if (isNonNullType(field.type)) out[field.name] = defaultValueForInput(field.type, next);
    }
    return out;
  }
  return {};
}

function selectionForField(field: GraphQLField<unknown, unknown>): string {
  const named = getNamedType(field.type);
  if (
    isObjectType(named) ||
    isInterfaceType(named) ||
    isUnionType(named)
  ) {
    return '__typename';
  }
  return '';
}

function introspectionEndpoints(
  schema: GraphQLSchema,
  config: Pick<GraphQLTargetConfig, 'endpoint' | 'variables'>,
): EndpointSpec[] {
  const pathTemplate = endpointPath(config.endpoint);
  const roots: Array<{
    type: 'query' | 'mutation';
    fields: Record<string, GraphQLField<unknown, unknown>> | undefined;
  }> = [
    { type: 'query', fields: schema.getQueryType()?.getFields() },
    { type: 'mutation', fields: schema.getMutationType()?.getFields() },
  ];

  const endpoints: EndpointSpec[] = [];
  for (const root of roots) {
    for (const [fieldName, field] of Object.entries(root.fields ?? {})) {
      if (fieldName.startsWith('__')) continue;
      const operationName = `${root.type === 'query' ? 'Query' : 'Mutation'}_${fieldName}`;
      const args = field.args ?? [];
      const variableDefinitions = args.map(arg => `$${arg.name}: ${String(arg.type)}`);
      const argumentUses = args.map(arg => `${arg.name}: $${arg.name}`);
      const selection = selectionForField(field);

      const document =
        `${root.type} ${operationName}` +
        (variableDefinitions.length > 0 ? `(${variableDefinitions.join(', ')})` : '') +
        ` { ${fieldName}` +
        (argumentUses.length > 0 ? `(${argumentUses.join(', ')})` : '') +
        (selection ? ` { ${selection} }` : '') +
        ' }';

      const generated: Record<string, unknown> = {};
      for (const arg of args) generated[arg.name] = defaultValueForInput(arg.type);
      const variables = {
        ...generated,
        ...(config.variables?.['*'] ?? {}),
        ...(config.variables?.[operationName] ?? {}),
      };

      const body: Record<string, unknown> = { query: document, operationName };
      if (Object.keys(variables).length > 0) body.variables = variables;

      endpoints.push({
        key: `POST ${pathTemplate}#${operationName}`,
        method: 'post',
        pathTemplate,
        operationId: operationName,
        summary: `GraphQL ${root.type} ${fieldName}`,
        pathParams: [],
        queryParams: [],
        headerParams: [],
        bodyContentType: 'application/json',
        bodyExample: body,
        graphql: {
          operationName,
          operationType: root.type,
          document,
        },
      });
    }
  }

  endpoints.sort((a, b) => a.key.localeCompare(b.key));
  return endpoints;
}

async function introspect(
  config: GraphQLTargetConfig,
  baseUrl: string,
): Promise<EndpointSpec[]> {
  const url = new URL(endpointPath(config.endpoint), baseUrl);
  const timeoutMs = config.timeoutMs ?? 15000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        accept: 'application/json',
        'content-type': 'application/json',
        'user-agent': 'authzilla/0.1',
        ...(config.headers ?? {}),
      },
      body: JSON.stringify({ query: getIntrospectionQuery({ descriptions: false }) }),
      signal: controller.signal,
      redirect: 'follow',
    });
    if (!response.ok) {
      throw new Error(`GraphQL introspection failed: HTTP ${response.status} at ${url}`);
    }
    let payload: any;
    try {
      payload = await response.json();
    } catch {
      throw new Error(`GraphQL introspection returned invalid JSON at ${url}`);
    }
    if (!payload?.data) {
      const detail = Array.isArray(payload?.errors)
        ? `: ${payload.errors.map((e: any) => e?.message ?? 'unknown error').join('; ')}`
        : '';
      throw new Error(`GraphQL introspection returned no schema data${detail}`);
    }
    const schema = buildClientSchema(payload.data as IntrospectionQuery);
    return introspectionEndpoints(schema, config);
  } catch (error) {
    if ((error as Error).name === 'AbortError') {
      throw new Error(`GraphQL introspection timed out after ${timeoutMs}ms at ${url}`);
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

export async function loadGraphQLEndpoints(
  config: GraphQLTargetConfig,
  configDir: string,
  baseUrl?: string,
): Promise<EndpointSpec[]> {
  let document = config.document;
  if (document === undefined && config.operations !== undefined) {
    const source = path.resolve(configDir, config.operations);
    try {
      document = readFileSync(source, 'utf8').replace(/^\uFEFF/, '');
    } catch {
      throw new Error(`Cannot read GraphQL operations file: ${source}`);
    }
  }
  if (document !== undefined) return buildGraphQLEndpoints(document, config);
  if (config.introspection === true) {
    if (!baseUrl) throw new Error('GraphQL introspection needs a target.baseUrl.');
    return introspect(config, baseUrl);
  }
  throw new Error(
    'GraphQL config needs graphql.operations, graphql.document, or graphql.introspection.',
  );
}
