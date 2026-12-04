# Authzilla Technical Reference

This document describes how Authzilla is implemented, how a scan is planned and executed, how access decisions are made, and what the output contains. It is intended for developers, reviewers, and advanced operators who need to understand or extend the scanner.

User-facing setup and examples live in:

- [Configuration](configuration.md)
- [GraphQL](graphql.md)
- [Usage](usage.md)
- [Safety](safety.md)

## Contents

1. [Purpose](#1-purpose)
2. [System overview](#2-system-overview)
3. [Repository layout](#3-repository-layout)
4. [Runtime requirements](#4-runtime-requirements)
5. [Scan lifecycle](#5-scan-lifecycle)
6. [Configuration model](#6-configuration-model)
7. [Endpoint model](#7-endpoint-model)
8. [OpenAPI loading, discovery, and imports](#8-openapi-loading-discovery-and-imports)
9. [GraphQL loading](#9-graphql-loading)
10. [Policy resolution](#10-policy-resolution)
11. [Request construction](#11-request-construction)
12. [Variable system](#12-variable-system)
13. [Bypass variants](#13-bypass-variants)
14. [Oracle and outcomes](#14-oracle-and-outcomes)
15. [Reports](#15-reports)
16. [GUI](#16-gui)
17. [Data model](#17-data-model)
18. [Validation and diagnostics](#18-validation-and-diagnostics)
19. [Security model](#19-security-model)
20. [Testing and verification](#20-testing-and-verification)
21. [Extension points](#21-extension-points)
22. [Known limitations](#22-known-limitations)
23. [Troubleshooting for developers](#23-troubleshooting-for-developers)
24. [Glossary](#24-glossary)

---

## 1. Purpose

Authzilla is an authorization test-matrix engine for APIs. It loads a set of role credentials, enumerates endpoints from OpenAPI, discovery, GraphQL documents or introspection, and HAR/Postman imports, then probes those endpoints across roles.

It looks for:

- **BAC** — vertical privilege escalation. A role reaches an endpoint that policy says it must not reach.
- **BOLA** — broken object-level authorization. A role reads or changes another role's resource.
- **BYPASS** — an expected denial can be bypassed with a path or header variant.

Authzilla is not a general-purpose fuzzer, a schema validator, or a complete penetration-testing tool. It tests authorization behavior that can be inferred from the scan configuration and the target's responses.

---

## 2. System Overview

```text
                 +----------------------+
                 |      CLI / GUI       |
                 |  cli.ts / gui.ts     |
                 +----------+-----------+
                            |
                            v
                 +----------------------+
                 |    config loader     |
                 |      config.ts       |
                 | YAML/JSON, env, zod  |
                 +----------+-----------+
                            |
                            v
                 +----------------------+
                 |   endpoint loader    |
                 |    endpoints.ts      |
                 +----+------------+----+
                      |            |
             +--------v---+   +----v-----------+
             |  OpenAPI   |   |    GraphQL     |
             |  spec.ts   |   |   graphql.ts   |
             +------------+   +----------------+
                      |            |
                      +-----+------+
                            |
                            v
                 +----------------------+
                 |      Scan runner     |
                 |      runner.ts       |
                 +----------+-----------+
                            |
          +-----------------+------------------+
          |                 |                  |
          v                 v                  v
   +-----------+     +-------------+    +-------------+
   |   plan    |     |   request   |    |   oracle    |
   |  plan.ts  |     | request.ts  |    |  oracle.ts  |
   +-----------+     +------+------+    +------+------+
                            |                  ^
                   +--------+--------+         |
                   | auth.ts / vars.ts|         |
                   +--------+--------+         |
                            |                  |
                            v                  |
                       target API  -----------+
                            |
                            v
                 +----------------------+
                 |       reports        |
                 |      report.ts       |
                 +----------------------+
```

The scanner uses one common endpoint representation for REST and GraphQL. Planning, request construction, policy matching, and reporting operate on `EndpointSpec` objects rather than protocol-specific structures.

---

## 3. Repository Layout

| Path | Role |
| --- | --- |
| `src/cli.ts` | Command-line entry point; `run`, `discover`, `import`, `gui`, and `validate` commands |
| `src/gui.ts` | Local HTTP dashboard and JSON API |
| `src/config.ts` | YAML/JSON loading, environment interpolation, zod validation, observed traffic loading |
| `src/endpoints.ts` | Combined OpenAPI, discovery, GraphQL, and import endpoint loading |
| `src/spec.ts` | OpenAPI bundling, `$ref` resolution, schema sampling, endpoint extraction |
| `src/discovery.ts` | Common OpenAPI path probing |
| `src/importers.ts` | HAR and Postman endpoint, observed-traffic, and variable import |
| `src/graphql.ts` | GraphQL document parsing, introspection, and operation-to-endpoint conversion |
| `src/types.ts` | Shared TypeScript types and scan result model |
| `src/policy.ts` | Manual, observed, inferred, and default access decisions |
| `src/plan.ts` | State ordering, BAC cases, BOLA cases, bypass cases |
| `src/runner.ts` | Scan orchestration, HTTP execution, state building, phases |
| `src/request.ts` | URL, query, header, body, and auth request construction |
| `src/auth.ts` | Bearer, API key, cookie, basic, and anonymous authentication |
| `src/vars.ts` | `{{var}}` interpolation, path filling, JSONPath extraction |
| `src/bypass.ts` | Default path, header, and method bypass variants |
| `src/oracle.ts` | Expected-vs-observed decision logic and finding severity |
| `src/report.ts` | Console output, matrix, JSON, and HTML reports |
| `src/utils.ts` | Pattern matching, redaction, truncation, concurrency, response helpers |
| `web/` | Static GUI assets: `index.html`, `app.js`, `style.css` |
| `examples/` | Local vulnerable REST and GraphQL demos |
| `docs/` | User and technical documentation |

Build output is written to `dist/`. The package is CommonJS targeting ES2022.

---

## 4. Runtime Requirements

- Node.js 18 or newer.
- `fetch` is provided by Node, so no HTTP client dependency is required.
- Node 20.6+ supports `--env-file`, which is useful for local credentials.
- Runtime dependencies:
  - `@apidevtools/swagger-parser` — OpenAPI bundling
  - `commander` — CLI
  - `graphql` — GraphQL parsing and printing
  - `jsonpath-plus` — extraction
  - `picocolors` — console formatting
  - `yaml` — YAML config and observed files
  - `zod` — config validation
- Development dependencies:
  - `typescript`
  - `tsx`
  - `@types/node`

---

## 5. Scan Lifecycle

A scan follows this sequence:

1. Load and validate the config.
2. Resolve environment references.
3. Load observed traffic from the configured file.
4. Load endpoints from OpenAPI, discovery, GraphQL, and imports.
5. Merge imported observed events and starter variables into the config.
6. Select roles and endpoints using CLI/GUI filters and `policy.coverage`.
7. Create initial state from `inputs` and `resources`.
8. Build per-role resource state.
9. Run BAC probes.
10. Run authorization-bypass probes, if enabled.
11. Run BOLA probes.
12. Run bypass variants for BOLA probes, if enabled.
13. Evaluate outcomes and produce findings.
14. Sanitize and write reports.
15. Set the process exit code.

### 5.1 Selection

- `--only` filters endpoints before coverage is applied.
- `--roles` filters roles.
- `policy.coverage` filters the remaining endpoints using endpoint pattern matching.
- If no endpoints remain, the scan fails.
- If no roles remain, the scan fails.

### 5.2 State phase

The state phase builds disposable resources for each role.

- Only endpoints the role is expected to access are included.
- Only `GET`, `POST`, `HEAD`, and `OPTIONS` endpoints are included.
- State endpoints are ordered by dependencies derived from `extract` rules and variable references.
- Each role's state requests run sequentially.
- Different roles can run concurrently.
- Successful `2xx` JSON responses are passed through configured JSONPath extractors.
- Extracted values are stored in the role scope and the ownership map.

Important safety detail: **`--safe` does not skip the state phase.** Mutations represented as `POST`, including GraphQL mutations, can still run during state setup if policy allows them. All GraphQL operations are sent as `POST`, so every allowed GraphQL query or mutation participates in the state phase. `--safe` only filters write methods from BAC, BOLA, and bypass probe phases.

### 5.3 BAC phase

BAC cases are generated for every selected role and endpoint where the expected decision is not `allow`.

- Endpoints expected to be denied are tested.
- Endpoints with no policy decision (`unknown`) are also included, but they produce `unknown` outcomes rather than findings.
- Safe methods run first.
- Write methods run second and are skipped by `--safe`.

### 5.4 Bypass phase

Bypass probes are generated for deny-expected endpoints.

- Already-vulnerable BAC pairs are excluded.
- Path, header, and method variants are applied.
- Write methods are excluded unless `--bypass-writes` or `policy.bypass.allowWrites` is enabled and safe mode is off.
- Bypass headers are applied after authentication.
- `HEAD` and `OPTIONS` variants are generated only for `GET` endpoints.

### 5.5 BOLA phase

BOLA cases are generated when all of the following are true:

- The actor is expected to have access to the endpoint.
- The actor is not the owner of the resource.
- The actor is not in `policy.superRoles`.
- The endpoint references a variable that has at least one owned value.

The actor's request is replayed with another role's resource value. The expected result is always denial.

### 5.6 BOLA bypass phase

When bypass is enabled, BOLA cases that were not already vulnerable are retried with bypass variants. The same safe/write rules apply.

### 5.7 Concurrency

- `mapLimit` implements a fixed-size worker pool.
- The state phase limits concurrency across roles.
- Later phases limit concurrency across test cases.
- Each HTTP request has an independent `AbortController` timeout.
- There are no automatic retries.

---

## 6. Configuration Model

Configs may be YAML or JSON. `loadConfig` performs these steps:

1. Read the file and remove a UTF-8 BOM.
2. Parse YAML, which also accepts JSON.
3. Recursively replace `{{env:NAME}}` references in all strings.
4. Fail if any referenced environment variable is missing.
5. Validate with zod.
6. Default `policy.mode` to `hybrid` if observed traffic or imports are present, otherwise `authoritative`.
7. Normalize observed events.
8. Load the optional observed traffic file relative to the config.

### 6.1 Environment interpolation

Only this form is resolved at config load time:

```yaml
token: "{{env:ADMIN_TOKEN}}"
```

Missing variables cause a hard error listing every missing name. Values are not logged by the loader.

Runtime variable interpolation is separate. `{{petId}}`, `{{userId}}`, and `{{role}}` are resolved when building requests.

### 6.2 Target

```yaml
target:
  baseUrl: https://api.example.com
  openapi: ./openapi.yaml
  graphql:
    endpoint: /graphql
    operations: ./operations.graphql
  discovery:
    enabled: true
  imports:
    - type: har
      path: ./capture.har
      role: user
```

| Field | Required | Notes |
| --- | --- | --- |
| `baseUrl` | yes | Must be a valid URL |
| `openapi` | one of | Path or URL |
| `graphql` | one of | GraphQL operations, inline document, or introspection |
| `discovery` | one of | Probes common OpenAPI paths when `openapi` is absent |
| `imports` | one of | HAR or Postman endpoint and observed-traffic sources |

At least one of `openapi`, `graphql`, `discovery.enabled`, or `imports` is required. All configured sources are combined and deduplicated by endpoint key.

GraphQL fields:

| Field | Default | Notes |
| --- | --- | --- |
| `endpoint` | `/graphql` | GraphQL HTTP path |
| `operations` | none | Path to a `.graphql` document |
| `document` | none | Inline GraphQL document |
| `variables` | `{}` | Per-operation variable overrides |
| `introspection` | `false` | Generate operations from an introspected schema |
| `headers` | none | Headers sent with the introspection POST |
| `timeoutMs` | `15000` | Introspection timeout |

Discovery fields:

| Field | Default | Notes |
| --- | --- | --- |
| `enabled` | `true` when the block is present | Turns probing on |
| `paths` | `/openapi.json`, `/swagger.json`, `/v3/api-docs` | Probe paths |
| `headers` | none | Headers sent with every probe |
| `timeoutMs` | `5000` | Per-probe timeout |

Import entries have `type` (`har` or `postman`), `path` relative to the config, and an optional `role`. If `role` is omitted, the first configured role is used.

### 6.3 Roles and authentication

```yaml
roles:
  admin:
    auth:
      type: bearer
      token: "{{env:ADMIN_TOKEN}}"
    headers:
      x-api-version: "2024-01-01"
```

Supported auth forms:

| Type | Fields | Applied as |
| --- | --- | --- |
| `none` | none | No auth |
| `bearer` | `token` | `Authorization: Bearer <token>` |
| `apiKey` | `in`, `name`, `value` | Header or query parameter |
| `cookie` | `cookies` | `Cookie: k=v; ...` |
| `basic` | `username`, `password` | Base64 `Authorization: Basic ...` |

Role headers are merged into the request before endpoint headers and overrides. Auth is applied after normal headers and body construction.

### 6.4 Policy

| Field | Default | Meaning |
| --- | --- | --- |
| `mode` | inferred | `authoritative` or `hybrid` |
| `infer` | `safe` | `none`, `safe`, or `aggressive` |
| `default` | `deny` | `allow`, `deny`, or `unknown` |
| `rules` | `[]` | Per-role allow and deny patterns |
| `observed` | none | Observed-traffic evidence |
| `bypass` | none | Bypass probe configuration |
| `denyStatuses` | `[401, 403, 404]` | Statuses that count as denial |
| `superRoles` | `[]` | Roles excluded from BOLA |
| `coverage` | `[]` | Endpoint patterns to test |
| `bolaVars` | `[]` | Variables eligible for BOLA; empty means all |

#### Authoritative mode

Manual rules are the primary policy. Deny wins over allow.

If a role has at least one manual rule and no rule matches an endpoint, the endpoint is treated as a manual denial. This preserves allow-list semantics.

If a role has no manual rules, resolution falls through to `policy.default`. Observed traffic and inference are not consulted in authoritative mode.

#### Hybrid mode

Resolution order is:

1. Manual rule.
2. Observed traffic.
3. Inferred heuristic.
4. `policy.default`.

#### Manual rules

```yaml
policy:
  rules:
    - role: user
      allow:
        - GET /me
        - GET /users/{id}
      deny:
        - DELETE /users/{id}
```

Deny patterns are checked before allow patterns. Multiple rules for the same role are combined by checking each rule.

#### Observed traffic

Observed traffic can come from `policy.observed.events` or an external file.

Accepted shapes:

```json
[
  { "role": "alice", "endpoint": "GET /pets", "status": 200 }
]
```

```json
{
  "events": [
    { "role": "alice", "method": "GET", "path": "/pets", "status": 200 }
  ]
}
```

```json
{
  "alice": ["GET /pets"],
  "bob": { "allow": ["GET /me"], "deny": ["GET /admin/users"] }
}
```

Normalization rules:

- `endpoint`, `path`, or `url` is required.
- `status` may be a number or numeric string.
- A missing status counts as observed access.
- `allowStatuses` defaults to a fixed success set: `200` through `208`, plus `226`.
- `denyStatuses` defaults to `401`, `403`, and `404`.
- Allow evidence wins over deny evidence for the same role/endpoint.
- Paths are normalized against the base URL path.
- A `deny` group in role-map form defaults missing statuses to `403`.

Observed traffic is evidence, not an authorization policy. `--record-observed` omits successful deny probes because those may be vulnerabilities.

#### Inference

Inference is only used in hybrid mode.

Safe inference:

- An operation marked explicitly public in OpenAPI is allowed.
- An anonymous role on an operation with security requirements is denied.

Aggressive inference adds:

- Non-privileged roles are denied on administrative paths.
- Privileged roles are allowed on administrative paths.

A role is privileged if it is in `superRoles` or its name matches `admin`, `owner`, `root`, or `super` as a role-name token.

GraphQL endpoints do not carry OpenAPI security metadata, so inference is limited for GraphQL targets.

### 6.5 Extraction and resources

```yaml
extract:
  - endpoint: POST /pets
    jsonpath: $.id
    name: petId
    scope: role
```

- `endpoint` may be an endpoint key or operation ID.
- `operationId` is an alternative selector.
- Omitting both applies the rule to every endpoint that runs in the state phase.
- Only the first JSONPath result is used.
- Objects are JSON-stringified before storage.
- `scope: role` is the default and keeps values private to the acting role.
- `scope: global` also places the value in global variables for all roles.

Seeded resources:

```yaml
resources:
  - var: petId
    owner: alice
    value: 1001
```

Seeds are added to the ownership map but not automatically placed into a role's variable scope. They are used for BOLA replay and as fallback values for non-state requests.

### 6.6 Request overrides

```yaml
requests:
  "POST /pets":
    body:
      name: "scan-{{role}}"
    query:
      dryRun: false
    headers:
      x-test-run: "true"
    path:
      petId: 1001
    skip: false
```

Overrides are matched by operation ID or endpoint key. The first matching entry in object order wins.

### 6.7 Defaults

```yaml
defaults:
  timeoutMs: 15000
  concurrency: 4
  followRedirects: false
```

Redirects are manual by default. A `3xx` response is therefore not automatically treated as success.

---

## 7. Endpoint Model

Every endpoint is normalized to `EndpointSpec`:

```ts
interface EndpointSpec {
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
```

### 7.1 Endpoint keys

| Source | Key format | Example |
| --- | --- | --- |
| OpenAPI | `METHOD /path/{param}` | `GET /pets/{petId}` |
| GraphQL | `POST /graphql#OperationName` | `POST /graphql#GetPet` |
| HAR/Postman | `METHOD /path/{param}` | `GET /pets/{id}` |

Keys are used for policy rules, coverage, extraction, request overrides, findings, and the access matrix.

### 7.2 Pattern matching

`matchEndpointKey` supports:

- Exact endpoint keys, case-insensitive.
- Path-only patterns, such as `/pets/{petId}`.
- Globs in path-only or full key patterns.
- `*` matches one path segment.
- `**` matches across path segments.

Examples:

```text
GET /pets/{petId}
/pets/*
DELETE /pets/**
POST /graphql#GetPet
```

A full key pattern with no glob must match exactly.

`--only` has additional shorthand:

- A bare HTTP method filters by method, for example `GET`.
- `METHOD /path` uses endpoint pattern matching.
- Any other value is a case-insensitive substring match against the key or path.

`policy.coverage` uses `matchEndpointKey` directly.

---

## 8. OpenAPI Loading, Discovery, and Imports

### 8.1 OpenAPI loading

`spec.ts` loads OpenAPI documents with `SwaggerParser.bundle`.

- Local paths are resolved by the caller.
- HTTP URLs are supported.
- Local `$ref` pointers are dereferenced for endpoint extraction.
- Recursive schema references are cut off to avoid infinite sampling.

Endpoint extraction:

1. Iterate `paths`.
2. For each supported method, merge path-level and operation-level parameters.
3. Operation-level parameters override path-level parameters with the same `in:name`.
4. Path parameters are always required.
5. Only `path`, `query`, and `header` parameters are retained.
6. Select the first JSON request body content type, otherwise the first content type.
7. Use an explicit example, the first named example, or a generated schema sample.
8. Use operation-level security or fall back to document-level security.
9. Sort endpoints by key.

Schema sampling supports:

- `example`
- `default`
- `enum`
- `allOf`, `oneOf`, `anyOf`
- arrays
- objects
- common string formats
- integer, number, and boolean primitives

The sampler has a depth limit of 8. Cyclic references become `null`.

Optional query/header examples are not sent. Only required parameters may fall back to the spec example.

### 8.2 Discovery

`discovery.ts` probes OpenAPI locations when no explicit `openapi` path or `--spec` override is configured.

- Default paths are `/openapi.json`, `/swagger.json`, and `/v3/api-docs`.
- Each probe is a GET with configurable headers and timeout.
- A response counts as a spec only if it is a non-empty object with `openapi` or `swagger` and a `paths` object.
- JSON and YAML are accepted.
- The first valid document is used for endpoint extraction.
- The `discover` CLI command runs the same probe without scanning.
- Discovery requests occur during `validate` when enabled.

### 8.3 HAR and Postman imports

`importers.ts` reads HAR `log.entries` or a Postman collection recursively.

- HAR endpoints come from `request.method` and `request.url`.
- Postman endpoints come from request `method` and `url`.
- Absolute URLs are reduced to a path and stripped of the configured `baseUrl` pathname.
- Numeric and UUID-like path segments become `{id}`, `{id2}`, and so on.
- Postman `{{variables}}` and `:variables` become path parameters.
- Query values, collection variables, and generated path IDs become starter inputs.
- JSON bodies are parsed; other bodies remain strings.
- Sensitive headers such as `Authorization`, `Cookie`, and `Host` are not copied.
- A HAR response status or saved Postman response code creates an observed event for the configured role.
- Imported events are merged into `policy.observed`; starter inputs are merged into `config.inputs` without overwriting existing values.
- Imported endpoints are synthetic. They have no OpenAPI security metadata and are deduplicated by endpoint key.

---

## 9. GraphQL Loading

GraphQL support uses a manual operations document by default and can generate operations from schema introspection when enabled.

`graphql.ts`:

1. Reads `graphql.operations` relative to the config, or uses `graphql.document`.
2. If neither is present and `graphql.introspection` is true, sends the standard introspection query to `baseUrl + graphql.endpoint`.
3. Builds a client schema with `buildClientSchema`.
4. Generates one operation for every query and mutation field.
5. Parses manual documents with `graphql.parse`.
6. Keeps query and mutation operations, and skips subscriptions.
7. Generates a synthetic `POST` endpoint for each operation.

### 9.1 Operation names and variables

- Named operation: `POST /graphql#Name`.
- Anonymous operation: `POST /graphql#anonymous`.
- Duplicate generated names receive numeric suffixes for endpoint keys.
- The original operation name is still sent as `operationName`.
- The full document is sent for every operation.
- `variables` are merged in this order:
  1. Defaults derived from variable types.
  2. `graphql.variables["*"]`.
  3. `graphql.variables[generatedName]`.

Variable defaults:

| Type | Default |
| --- | --- |
| `ID` | `"1"` |
| `String` | `"string"` |
| `Int` / `Float` | `0` |
| `Boolean` | `true` |
| List | `[]` |
| Enum | First enum value |
| Input object | Required fields with generated defaults |
| Custom scalar | `"string"` |

Custom scalar and input-object defaults are placeholders and may need explicit overrides.

### 9.2 Introspection

When `graphql.introspection: true` and no document is supplied:

- Authzilla sends `getIntrospectionQuery()` as a JSON POST.
- `graphql.headers` and `graphql.timeoutMs` control the request.
- Root query fields produce `Query_<field>` operations.
- Root mutation fields produce `Mutation_<field>` operations.
- Fields starting with `__` are skipped.
- Each field argument becomes a GraphQL variable.
- Object, interface, and union results are selected with `__typename`.
- Generated variables use the same type defaults as manual operations.
- `graphql.variables["*"]` and `graphql.variables[OperationName]` override generated values.

Introspection happens before the scan and during `validate`, so it can fail on servers that disable introspection or require separate documentation credentials.

### 9.3 GraphQL BOLA

GraphQL BOLA uses the same variable-reference discovery as REST.

- Variables referenced inside the operation body are discovered recursively.
- Extracted IDs are supplied through `graphql.variables`.
- BOLA overrides are written as top-level variables.

Example:

```yaml
graphql:
  variables:
    GetPet:
      id: "{{petId}}"
```

This produces the GraphQL request variable:

```json
{ "id": "1003" }
```

BOLA replay works best when the resource ID is a top-level variable. If the ID is nested inside an input object, BOLA discovery may still find it, but the replay override replaces the top-level variable and can invalidate the input shape. Prefer top-level ID variables for BOLA testing.

### 9.4 GraphQL error handling

A GraphQL response is treated as a denial when:

- The endpoint is a GraphQL endpoint.
- `errors` is a non-empty array.
- `data` is missing, `null`, or recursively empty.

This covers the common HTTP `200` authorization-failure pattern.

If `data` contains non-empty values, the response is not treated as a denial.

The console matrix shows GraphQL denials as `200!`.

---

## 10. Policy Resolution

`resolvePolicy` returns:

```ts
interface PolicyDecision {
  access: 'allow' | 'deny' | 'unknown';
  source: 'manual' | 'observed' | 'inferred' | 'default' | 'unknown';
  reason?: string;
}
```

### 10.1 Precedence

```text
manual deny
manual allow
authoritative allow-list fallback (authoritative only)
observed access
inferred access (hybrid only)
policy.default
unknown
```

An authoritative role with at least one rule is treated as an allow-list. An endpoint that matches neither allow nor deny is denied by the manual source.

### 10.2 Unknown policy

If `policy.default` is `unknown`, endpoints without another decision produce `unknown` attempts. They are counted and warned about but are not findings.

Use `validate` to find role/endpoint pairs with no decision.

---

## 11. Request Construction

`buildRequest` produces:

```ts
interface BuiltRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  missing: string[];
}
```

### 11.1 Variable precedence

Merged values are built as:

1. Role variables: built-in `role`, then global variables, then role scope.
2. `requests.<endpoint>.path`.
3. BOLA/test-case overrides.

Test-case overrides have the highest precedence.

### 11.2 Path parameters

- `{name}` placeholders are replaced.
- Values are URL-encoded.
- Missing or empty values are reported.
- String values may contain further `{{var}}` references.
- Unresolved references leave the path parameter missing.

### 11.3 Query parameters

- Override query value first.
- Then resolved variable value.
- Required parameters may fall back to the spec example.
- Optional parameters are omitted when no value exists.
- Required missing parameters are recorded.

### 11.4 Headers

Default headers:

```text
accept: application/json
user-agent: authzilla/0.1
```

Then:

1. Role headers.
2. Request override headers.
3. Header parameters.
4. Authentication.
5. Bypass headers.

Bypass headers are intentionally last and can overwrite an auth header with the same name.

### 11.5 Body

- Bodies are sent for `POST`, `PUT`, `PATCH`, and `DELETE`.
- The body source is the override body if present, otherwise the spec/GraphQL body example.
- String values are interpolated recursively.
- Content type is the endpoint content type or `application/json`.

### 11.6 Authentication

Authentication is applied to headers or query after the normal request is built.

- API keys in query strings can collide with an existing query parameter of the same name.
- Cookie auth sends a single joined `Cookie` header.
- Basic auth encodes UTF-8 `username:password`.

### 11.7 Bypass path preservation

When a bypass variant rewrites the path, the built URL preserves the rewritten path instead of allowing the URL parser to normalize dot segments or encoded slashes.

When a method variant is present, the request uses that method while the finding still references the original endpoint key. `HEAD` and `OPTIONS` variants do not send a body.

---

## 12. Variable System

Variable references use:

```text
{{ name }}
```

Valid names may contain letters, digits, underscores, dots, and hyphens.

### 12.1 Runtime sources

- `inputs` — global seed values.
- `resources` — ownership seeds.
- `role` — built-in actor name.
- Extractors — values captured from state responses.
- GraphQL operation variables — defaults and overrides.
- Request overrides — explicit values.

### 12.2 Extraction

`applyExtraction` runs JSONPath against the parsed JSON response.

- Only `2xx` state responses with parseable JSON are eligible.
- The first result is stored.
- Objects are stored as JSON strings.
- `role` scope is private.
- `global` scope is shared.

### 12.3 Ownership

State tracks:

```text
variable name -> [{ value, owner }]
```

Ownership is used by BOLA planning. BOLA does not rely on the target's response to prove ownership; ownership comes from the configuration or the role that created the resource.

---

## 13. Bypass Variants

Default path variants:

| Name | Transformation |
| --- | --- |
| `trailing-slash` | Add a trailing slash |
| `duplicate-slash` | Prefix the path with an extra slash |
| `case` | Uppercase non-placeholder path segments |
| `semicolon` | Append `;.json` to the last segment |
| `suffix-json` | Append `.json` to the last segment |
| `encoded-slash` | Prefix the last segment with `%2F` |
| `dot-segment` | Prefix the path with `/.` (for example `/./pets`) |
| `path-traversal` | Prefix the path with `/..;` |
| `encoded-dot` | Prefix the path with `/%2e` |
| `null-byte` | Append `%00` |

Default headers:

```text
x-forwarded-for: 127.0.0.1
x-real-ip: 127.0.0.1
x-client-ip: 127.0.0.1
x-forwarded-host: localhost
x-original-url: {path}
x-rewrite-url: {path}
x-http-method-override: GET
x-forwarded-proto: https
forwarded: for=127.0.0.1;proto=https;host=localhost
```

`{path}` and `{method}` in header values are replaced per endpoint.

Method variants are generated for `GET` endpoints only. The default methods are `HEAD` and `OPTIONS`.

Path variants that produce no change are skipped. Bypass is not proof of a vulnerability by itself. The response still has to look successful under the oracle rules, and the finding should be manually verified.

---

## 14. Oracle and Outcomes

The oracle compares the expected access decision with the actual response.

### 14.1 Success and denial

A response is successful when:

- Status is `200` to `299`.
- The response is not a GraphQL authorization error.

A response is denied when:

- Status is in `policy.denyStatuses`.
- Or the GraphQL error pattern is present.

### 14.2 Outcome matrix

| Expected | Actual | Outcome |
| --- | --- | --- |
| `unknown` | any | `unknown` |
| `allow` | success | `pass` |
| `allow` | denied | `info` |
| `allow` | other | `inconclusive` |
| `deny` | denied | `pass` |
| `deny` | success | `vuln` |
| `deny` | other non-success | `inconclusive` |
| any | transport error | `error` |
| any | dry-run, unknown role, missing variable | `skipped` |

`BOLA` and `BYPASS` attempts always use an expected decision of `deny`.

### 14.3 Findings

Only `vuln` outcomes produce findings.

Finding types:

- `BAC`
- `BOLA`
- `BYPASS`

### 14.4 Severity

BOLA:

- `critical` if the response confirms the other role's resource value, or the method is a write.
- `high` if the response has a non-empty body but does not confirm the value.
- `medium` otherwise.

BYPASS:

- `critical` for write methods.
- `high` for non-write methods with a non-empty body.
- `medium` otherwise.

BAC:

- `high` for write methods or non-empty bodies.
- `medium` otherwise.

`low` and `info` are valid types in the model but are not currently emitted by the oracle.

### 14.5 Value confirmation

BOLA confirmation checks whether the requested resource value appears in the response.

- JSON is traversed recursively and scalar values are compared as strings.
- Text bodies use a boundary-aware regular expression for values of at least two characters.
- Confirmation is evidence, not proof of ownership.

---

## 15. Reports

Every scan writes a JSON report. HTML is written unless `--no-html` is used.

```text
reports/
  bac-report-YYYYMMDD-HHMMSS.json
  bac-report-YYYYMMDD-HHMMSS.html
```

The timestamp uses local time.

### 15.1 Console output

The console report includes:

- Target and endpoint count.
- Selected roles.
- Test counts by outcome.
- Findings sorted by severity and endpoint.
- Curl-style reproduction hints.
- Warnings, limited to the first 12 in the console.
- Optional access matrix with `--matrix`.

The matrix contains state and BAC attempts, not BOLA/bypass attempts. GraphQL denials are marked with `!`.

### 15.2 JSON report

The JSON report is a sanitized `ScanResult` containing:

- Timestamps.
- Target.
- Endpoint count.
- Roles.
- Outcome counts and error count.
- Warnings.
- Findings with request/response evidence.
- Every attempt, including skipped, unknown, and error attempts.

### 15.3 HTML report

The HTML report contains:

- Summary cards.
- Severity and type badges.
- Findings table.
- Collapsible request/response evidence.
- Policy source and bypass details.

### 15.4 Redaction and truncation

Request and response headers are redacted when the header name matches:

```text
authorization, api-key, apikey, token, secret, cookie,
password, session, credential
```

Request query values are redacted using the same key test.

Truncation:

- Request body: 1500 characters.
- Response body: 1500 characters in JSON, 2000 characters in HTML evidence.
- Error messages: 400 characters.

Caveats:

- Redaction is key-based, not content-based.
- A token inside a response body is not redacted.
- A secret in a URL query string can still appear in the stored URL string.
- Parsed response JSON is retained in the JSON report even when the text body is truncated.
- Reports from real systems must be treated as sensitive.

### 15.5 Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed with no findings |
| `1` | Configuration or runtime error |
| `2` | Scan completed with at least one finding |

### 15.6 Observed traffic recording

`--record-observed <file>` writes observed evidence from:

- Successful state probes.
- Denied state or BAC probes.

It excludes BOLA and bypass attempts. Successful deny probes are omitted because they may be vulnerabilities.

The file includes a warning explaining that observed traffic is evidence, not policy.

---

## 16. GUI

The GUI is a local HTTP server with a static frontend.

### 16.1 Defaults

- Host: `127.0.0.1`
- Port: `4700`
- Config directory: current directory
- Output directory: `reports/gui`
- Safe mode: on by default
- BOLA: off by default
- Bypass: off by default

Note the difference from the CLI: the CLI runs BOLA by default, while the GUI requires an explicit BOLA request.

### 16.2 API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/configs` | List top-level config files |
| `GET` | `/api/policy?config=...` | Load config, endpoints, and policy view |
| `POST` | `/api/scan` | Start a scan |
| `GET` | `/api/run/:id` | Poll run status and logs |
| `GET` | `/api/run/:id/report.json` | Download JSON report |
| `GET` | `/api/run/:id/report.html` | Download HTML report |

### 16.3 Constraints

- Only one scan can run at a time.
- Request bodies are limited to 1 MB.
- Output directories must stay inside the working directory.
- Cross-origin requests are rejected.
- Safe mode must be turned off explicitly, with `confirmWrites=true`, before write testing.
- Bypass write probes require safe mode off.
- Config discovery is top-level only and ignores `permission-matrix*.json`.
- The GUI has no authentication; keep it bound to localhost.

### 16.4 GUI run model

A run record stores:

- Status: `running`, `completed`, or `failed`.
- Start and finish timestamps.
- Config name.
- Up to 2000 log lines.
- Error message, if any.
- Compact result and report paths.

The compact result includes sanitized findings and attempts needed by the dashboard.

---

## 17. Data Model

Important types:

| Type | Purpose |
| --- | --- |
| `ScanConfig` | Fully validated scan configuration |
| `EndpointSpec` | Protocol-neutral endpoint |
| `RoleConfig` | Role auth and headers |
| `PolicyRule` | Manual allow/deny patterns |
| `PolicyDecision` | Access decision plus source |
| `ObservedPolicy` | Observed traffic and status configuration |
| `ExtractRule` | JSONPath extraction rule |
| `ResourceSeed` | Pre-known owned resource |
| `RequestOverride` | Per-endpoint request changes |
| `GraphQLTargetConfig` | GraphQL operations, variables, and introspection |
| `DiscoveryConfig` | OpenAPI probe paths, headers, and timeout |
| `ImportConfig` | HAR or Postman source and observed role |
| `Attempt` | One planned or executed request |
| `Finding` | A confirmed vulnerable outcome |
| `ScanResult` | Complete scan output |

An attempt may have no request when the request could not be built, for example because a variable is missing or the role is unknown.

---

## 18. Validation and Diagnostics

### 18.1 `validate`

`validate` does not run scan probes. It:

- Loads the config and endpoints.
- May send GET requests for discovery and a POST for GraphQL introspection when enabled.
- Merges imported endpoints, observed events, and starter variables.
- Applies coverage.
- Resolves policy for every role/endpoint pair.
- Shows allow/deny/unknown counts by role.
- Shows the source of allow decisions.
- Lists policy patterns that match no endpoint.
- Lists endpoints denied to every role.
- Reports role/endpoint pairs with no decision.

### 18.2 `discover`

`discover` loads the config and probes the configured OpenAPI paths. It prints each valid document's probe path, URL, and OpenAPI/Swagger version. It does not run a scan.

### 18.3 `import`

`import` reads a HAR file or Postman collection and prints extracted endpoints, observed events, and starter variables. It can write the result with `--out`. It does not send requests.

### 18.4 Warnings

Warnings are deduplicated and can include:

- Dependency cycles in state ordering.
- Extracted state values.
- Requested roles that are not defined.
- Unknown policy outcomes.
- Bypass enabled but no unmatched deny endpoints.

Warnings are printed to the console and stored in the JSON report.

---

## 19. Security Model

Authzilla is intended only for systems you own or are explicitly authorized to test.

### 19.1 Safe defaults

- `followRedirects` is off.
- Bypass is off by default.
- Bypass writes are off by default.
- The GUI binds to localhost.
- The GUI defaults to safe mode.
- Reports are redacted where header/query key names are recognizable.

### 19.2 Important cautions

- State-phase setup can send `POST` requests even with `--safe`.
- GraphQL mutations are `POST` and therefore also run in the state phase when allowed.
- Discovery and introspection send requests during `validate` when enabled.
- Introspection headers may contain documentation credentials and are used only for the schema request, not endpoint scans.
- `--bypass-writes` performs state-changing bypass probes.
- BOLA write probes can modify or delete another role's resources.
- There is no automatic cleanup of created resources.
- There are no retries or rate-limit controls.
- Reports may contain sensitive response data.
- The GUI has no authentication.

### 19.3 Recommended operating procedure

1. Read the target's rules of engagement.
2. Use dedicated test accounts.
3. Run `validate` first.
4. Run with `--safe` for an initial pass.
5. Inspect findings before enabling write or bypass modes.
6. Keep reports private.
7. Rotate any credential that may have leaked.

---

## 20. Testing and Verification

There is no unit-test framework in the repository. The demos are integration smoke tests.

Local verification commands:

```bash
npm run typecheck
npm run build
```

REST demo:

```bash
npm run mock
# second terminal
npm run demo
```

GraphQL demo:

```bash
npm run mock:graphql
# second terminal
npm run demo:graphql
```

Current expected demo behavior:

| Demo | Endpoints | Tests | Findings |
| --- | --- | --- | --- |
| REST Petstore | 6 | 29 | 9 |
| GraphQL | 7 | 36 | 10 |

The GraphQL demo covers:

- Query with no variables
- Query with a variable
- State-building mutation and extraction
- BOLA read
- BOLA write
- Fragment-based search query
- Vertical BAC on an admin query

Counts can change when demo behavior or policy rules change.

Feature smoke checks:

- Serve an OpenAPI file at `/openapi.json` and run `discover` and `validate`.
- Import a HAR or Postman collection and run `validate` with `target.imports`.
- Enable GraphQL introspection, run `validate`, then scan a `Query_*` operation.
- Run `--bypass --dry-run --json` and confirm path, header, and method variants appear.

---

## 21. Extension Points

### Add an auth type

1. Extend `AuthConfig` in `types.ts`.
2. Add the zod variant in `config.ts`.
3. Implement application in `auth.ts`.
4. Update `docs/configuration.md`.

### Add an endpoint source

1. Produce `EndpointSpec[]`.
2. Add loading to `endpoints.ts`.
3. Use a stable key format and populate parameters, body, and security metadata where available.
4. Add policy and extraction compatibility tests.

### Add a bypass variant

1. Add a transform in `bypass.ts`.
2. Add it to `DEFAULT_BYPASS_PATH_VARIANTS` or a header list.
3. Ensure the variant preserves path parameters and is not a duplicate.
4. Verify no unintended writes are enabled.

### Add a policy source

1. Extend `PolicySource` in `types.ts`.
2. Add resolution in `policy.ts`.
3. Preserve the documented precedence.
4. Surface the source in reports and `validate`.

### Add a report field

1. Extend `Finding` or `ScanResult`.
2. Populate it in `oracle.ts` or `runner.ts`.
3. Update JSON and HTML rendering.
4. Confirm sanitization behavior.

### Extend GraphQL operations

Manual documents and introspection both produce `EndpointSpec` objects. To extend generation:

- Add richer introspection selections beyond `__typename`.
- Add local SDL support.
- Add field-level authorization cases.
- Add a policy model for field paths.

Subscriptions would require WebSocket or SSE support, which is outside the current HTTP request model.

### Add a discovery source

1. Add a probe or source loader that produces an OpenAPI-like document.
2. Return `DiscoveredSpec` entries with a stable source label.
3. Wire it into `discovery.ts` or `endpoints.ts`.
4. Keep probe headers and timeouts configurable.

### Add an import format

1. Produce `ImportResult` with endpoints, observed events, and starter inputs.
2. Normalize paths against `target.baseUrl`.
3. Do not copy sensitive headers.
4. Add it to the `ImportConfig` type and zod schema.
5. Update `docs/configuration.md`.

---

## 22. Known Limitations

- OpenAPI discovery probes only the configured common paths; it does not crawl.
- GraphQL introspection must be enabled on the server and in the config.
- Introspection-generated operations use shallow `__typename` selections.
- HAR/Postman imports create synthetic endpoints and do not infer OpenAPI security metadata.
- No automatic role discovery.
- No OAuth/OIDC login flow, token refresh, or CSRF handling.
- No cookie jar across requests.
- No retries, backoff, or rate-limit awareness.
- No custom proxy, TLS, or certificate configuration.
- No response diffing between roles.
- No field-level GraphQL authorization testing.
- No GraphQL subscriptions.
- No WebSocket testing.
- No automatic cleanup of resources created during state setup.
- `--safe` does not prevent state-phase `POST` or GraphQL mutation requests.
- BOLA replay is most reliable for top-level scalar variables.
- GraphQL custom scalar and input-object defaults are placeholders.
- Report redaction is name-based and incomplete for URLs and response bodies.
- Low and informational severities are modeled but not generated.
- Attempt IDs are process-global and can continue across GUI runs.
- No built-in unit test suite.

---

## 23. Troubleshooting for Developers

### `No endpoints matched the --only filter`

Check the endpoint key format. GraphQL endpoints include the operation name after `#`.

### `No endpoints matched the configured policy.coverage`

Coverage patterns use `matchEndpointKey`; a GraphQL operation needs a pattern such as `POST /graphql#GetPet`.

### `Cannot read GraphQL operations file`

The path is resolved relative to the config file, not the current working directory.

### `missing variable(s)`

A path, query, header, or GraphQL variable has no value. Add an extractor, a resource seed, an input, or a request/GraphQL variable override.

### BOLA is skipped

BOLA requires an owned resource value and an endpoint that references it. Confirm the extract rule or resource seed and that the actor is allowed on the endpoint.

### `npm run demo` or `npm run demo:graphql` fails under `tsx`

Check for a UTF-8 BOM before a shebang in `src/cli.ts`. Node can run the built file while esbuild may reject a BOM-prefixed shebang.

### Everything is denied

Check `policy.denyStatuses`. `404` is treated as a denial by default because hiding another tenant's object is a valid access-control response.

### GUI does not list a config

The GUI lists top-level files only. Use `--config-dir` to point at the directory containing the config.

---

## 24. Glossary

| Term | Meaning |
| --- | --- |
| Actor | The role making the request |
| Owner | The role that owns the resource |
| State | Resources created during a scan's setup phase |
| Extraction | Reading a value from a response into a variable |
| Coverage | Endpoint patterns included in the scan |
| Super role | A role allowed to cross object ownership boundaries |
| Observed policy | Access evidence derived from captured traffic |
| Inferred policy | Heuristic access decisions from OpenAPI metadata and role names |
| GraphQL operation | A query or mutation from a document or introspection |
| Discovery | Probing common paths for an OpenAPI document |
| Import | Extracting endpoints and evidence from HAR/Postman traffic |
| BOLA | Broken object-level authorization |
| BAC | Broken access control / vertical privilege escalation |
| Bypass | A path, header, or method variation that avoids an expected denial |
