import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  Kind,
  OperationDefinitionNode,
  TypeNode,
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

export function loadGraphQLEndpoints(
  config: GraphQLTargetConfig,
  configDir: string,
): EndpointSpec[] {
  let document = config.document;
  if (document === undefined) {
    if (config.operations === undefined) {
      throw new Error('GraphQL config needs graphql.operations or graphql.document.');
    }
    const source = path.resolve(configDir, config.operations);
    try {
      document = readFileSync(source, 'utf8').replace(/^\uFEFF/, '');
    } catch {
      throw new Error(`Cannot read GraphQL operations file: ${source}`);
    }
  }
  return buildGraphQLEndpoints(document, config);
}
