export type Scalar = string | number | boolean;

export type HttpMethod = 'get' | 'post' | 'put' | 'patch' | 'delete' | 'head' | 'options';

export type AccessDecision = 'allow' | 'deny' | 'unknown';
export type PolicySource = 'manual' | 'observed' | 'inferred' | 'default' | 'unknown';
export type PolicyMode = 'authoritative' | 'hybrid';
export type InferMode = 'none' | 'safe' | 'aggressive';

export interface PolicyDecision {
  access: AccessDecision;
  source: PolicySource;
  reason?: string;
}

export type AuthConfig =
  | { type: 'none' }
  | { type: 'bearer'; token: string }
  | { type: 'apiKey'; in: 'header' | 'query'; name: string; value: string }
  | { type: 'cookie'; cookies: Record<string, string> }
  | { type: 'basic'; username: string; password: string };

export interface RoleConfig {
  auth: AuthConfig;
  headers?: Record<string, string>;
}

export interface ExtractRule {
  /** Match by endpoint key ("POST /pets"), operationId, or omit to apply to all endpoints. */
  endpoint?: string;
  operationId?: string;
  /** Variable name to store the extracted value under. */
  name: string;
  /** JSONPath expression evaluated against the response body, e.g. "$.id". */
  jsonpath: string;
  /** "role" (default) keeps the value private to the acting role; "global" shares it. */
  scope?: 'role' | 'global';
}

export interface PolicyRule {
  role: string;
  /** Endpoint patterns the role is allowed to reach: "GET /pets", "DELETE /pets/*". */
  allow: string[];
  /** Endpoint patterns the role must never reach. Deny wins over allow. */
  deny?: string[];
}

export interface ObservedEvent {
  role: string;
  /** Endpoint key or path pattern observed for this role, e.g. "GET /pets" or "/pets/*". */
  endpoint?: string;
  method?: string;
  path?: string;
  url?: string;
  status?: number;
}

export interface ObservedPolicy {
  /** JSON/YAML file resolved relative to the scan config. */
  file?: string;
  events: ObservedEvent[];
  /** Statuses that prove access when traffic is observed. Defaults to all 2xx. */
  allowStatuses: number[];
  /** Statuses that prove denial when traffic is observed. Defaults to 401/403/404. */
  denyStatuses: number[];
}

export interface BypassVariant {
  /** Stable identifier, e.g. "path:trailing-slash" or "header:x-forwarded-for". */
  name: string;
  description: string;
  /** Rewritten path template used for the request. */
  path?: string;
  /** Replacement HTTP method used for the request. */
  method?: HttpMethod;
  /** Extra headers merged after authentication. */
  headers?: Record<string, string>;
}

export interface BypassConfig {
  enabled: boolean;
  /** Path mutations to try: trailing-slash, duplicate-slash, dot-segment, etc. */
  pathVariants: string[];
  /** Extra request headers to try. Empty disables header variants. */
  headers: Record<string, string>;
  /** HTTP methods to try instead of GET, for verb-tampering probes. */
  methods: HttpMethod[];
  /** Include state-changing endpoints. Off by default. */
  allowWrites: boolean;
}

export interface RequestOverride {
  body?: unknown;
  query?: Record<string, Scalar>;
  headers?: Record<string, string>;
  /** Explicit path-parameter values, keyed by parameter name. */
  path?: Record<string, Scalar>;
  /** Skip this endpoint entirely. */
  skip?: boolean;
}

export interface ResourceSeed {
  /** Variable name the resource id is exposed as (e.g. "petId"). */
  var: string;
  /** Role that owns the seeded resource. */
  owner: string;
  value: Scalar;
}

export interface GraphQLTargetConfig {
  /** GraphQL HTTP path, for example "/graphql". */
  endpoint: string;
  /** Path to a .graphql document containing named operations, relative to the config. */
  operations?: string;
  /** Inline GraphQL document. Use this instead of `operations`. */
  document?: string;
  /** Per-operation variable values. Keys are operation names; "*" applies to all. */
  variables?: Record<string, Record<string, unknown>>;
  /** Generate operations from an enabled introspection endpoint when no document is supplied. */
  introspection?: boolean;
  /** Headers used for the introspection request. */
  headers?: Record<string, string>;
  /** Introspection request timeout in milliseconds. */
  timeoutMs?: number;
}

export interface DiscoveryConfig {
  enabled: boolean;
  /** Absolute paths probe the origin and any base path; relative paths join target.baseUrl. */
  paths: string[];
  /** Headers used while probing, for example a documentation bearer token. */
  headers?: Record<string, string>;
  /** Per-request timeout in milliseconds. */
  timeoutMs: number;
}

export interface ImportConfig {
  type: 'har' | 'postman';
  /** Path to the HAR or Postman collection, relative to the scan config. */
  path: string;
  /** Role name attached to observed events from this import. */
  role?: string;
}

export interface GraphQLEndpointMeta {
  operationName?: string;
  operationType: 'query' | 'mutation' | 'subscription';
  document: string;
}

export interface ScanConfig {
  target: {
    baseUrl: string;
    openapi?: string;
    graphql?: GraphQLTargetConfig;
    discovery?: DiscoveryConfig;
    imports?: ImportConfig[];
  };
  roles: Record<string, RoleConfig>;
  policy: {
    /** "authoritative" keeps the old allow-list semantics; "hybrid" falls through to observed/inferred evidence. */
    mode: PolicyMode;
    /** Heuristic inference level used when hybrid policy has no manual or observed decision. */
    infer: InferMode;
    /** Final fallback when no source can decide. Set to "unknown" to list policy gaps. */
    default: AccessDecision;
    rules: PolicyRule[];
    observed?: ObservedPolicy;
    bypass?: BypassConfig;
    denyStatuses: number[];
    /** Roles that legitimately bypass object-level ownership checks (e.g. admin). */
    superRoles: string[];
    /** Endpoint patterns to test. Empty means all spec endpoints. */
    coverage: string[];
    /** Resource variables eligible for BOLA replay. Empty means all variables. */
    bolaVars: string[];
  };
  extract: ExtractRule[];
  inputs: Record<string, Scalar>;
  resources: ResourceSeed[];
  requests: Record<string, RequestOverride>;
  defaults: { timeoutMs: number; concurrency: number; followRedirects: boolean };
}

export interface ParamSpec {
  name: string;
  in: 'path' | 'query' | 'header';
  required: boolean;
  example?: unknown;
}

export interface EndpointSpec {
  key: string;
  method: HttpMethod;
  pathTemplate: string;
  operationId?: string;
  summary?: string;
  pathParams: ParamSpec[];
  queryParams: ParamSpec[];
  headerParams: ParamSpec[];
  bodyContentType?: string;
  bodyExample?: unknown;
  security?: unknown;
  graphql?: GraphQLEndpointMeta;
}

export type AttemptKind = 'state' | 'bac' | 'bola' | 'bypass';
export type Outcome = 'pass' | 'vuln' | 'info' | 'error' | 'skipped' | 'inconclusive' | 'unknown';

export interface HttpRequestRecord {
  method: string;
  url: string;
  headers: Record<string, string>;
  query: Record<string, string>;
  body?: string;
}

export interface HttpResponseRecord {
  status: number;
  headers: Record<string, string>;
  body: string;
  json?: unknown;
  location?: string;
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface Finding {
  id: string;
  type: 'BAC' | 'BOLA' | 'BYPASS';
  severity: Severity;
  endpoint: string;
  method: string;
  actor: string;
  owner?: string;
  expected: 'allow' | 'deny';
  status: number;
  policySource?: PolicySource;
  resourceVariable?: string;
  resourceValue?: Scalar;
  resourceConfirmed?: boolean;
  bypass?: BypassVariant;
  message: string;
  request: HttpRequestRecord;
  response: HttpResponseRecord;
}

export interface Attempt {
  id: string;
  kind: AttemptKind;
  endpoint: EndpointSpec;
  actor: string;
  owner?: string;
  expected: AccessDecision;
  outcome: Outcome;
  note?: string;
  request?: HttpRequestRecord;
  response?: HttpResponseRecord;
  error?: string;
  resourceVariable?: string;
  resourceValue?: Scalar;
  policySource?: PolicySource;
  bypass?: BypassVariant;
  finding?: Finding;
}

export interface ScanResult {
  startedAt: string;
  finishedAt: string;
  target: string;
  endpointCount: number;
  roles: string[];
  counts: Record<Outcome, number>;
  errorCount: number;
  warnings: string[];
  findings: Finding[];
  attempts: Attempt[];
}

