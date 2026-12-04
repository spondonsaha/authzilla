# Configuration

Authzilla reads YAML or JSON scan configs. Start from [`examples/scan.config.yaml`](../examples/scan.config.yaml).

```yaml
target:
  baseUrl: https://api.example.com
  openapi: ./openapi.yaml

roles:
  admin:
    auth:
      type: bearer
      token: "{{env:ADMIN_TOKEN}}"
  user:
    auth:
      type: apiKey
      in: header
      name: X-API-Key
      value: "{{env:USER_KEY}}"
  anon:
    auth:
      type: none

policy:
  mode: authoritative
  default: deny
  denyStatuses: [401, 403, 404]
  superRoles: [admin]
  rules:
    - role: admin
      allow:
        - GET /users
        - GET /users/{id}
        - DELETE /users/{id}
    - role: user
      allow:
        - GET /me
        - GET /users/{id}
    - role: anon
      allow: []
```

## target

| Field | Description |
| --- | --- |
| `baseUrl` | API origin, for example `https://api.example.com` |
| `openapi` | Path or URL to the OpenAPI document, relative to the config file |
| `graphql` | GraphQL endpoint and operations or introspection; see [GraphQL](graphql.md) |
| `discovery` | Probe common OpenAPI locations when `openapi` is not set |
| `imports` | HAR or Postman collections that add endpoints and observed traffic |

Provide at least one of `openapi`, `graphql`, `discovery.enabled`, or `imports`.

If your OpenAPI paths already include a prefix such as `/api/v2`, do not repeat it in `baseUrl`.

### Spec discovery

Probe common OpenAPI locations when no explicit `openapi` file or `--spec` override is given:

```yaml
target:
  baseUrl: https://api.example.com
  discovery:
    enabled: true
    paths:
      - /openapi.json
      - /swagger.json
      - /v3/api-docs
    headers:
      authorization: "Bearer {{env:DOCS_TOKEN}}"
    timeoutMs: 5000
```

Use the CLI to inspect what is reachable without running a scan:

```bash
node dist/cli.js discover -c scan.config.yaml
```

The first valid document found is used for the scan.

### Importing HAR or Postman

Add captured traffic as an endpoint source:

```yaml
target:
  baseUrl: https://api.example.com
  imports:
    - type: har
      path: ./capture.har
      role: user
    - type: postman
      path: ./collection.json
      role: admin
```

Each import produces:

- Endpoints with method, path, query/header parameters, and body examples.
- Observed traffic events when the capture includes a response status.
- Starter input variables from path, query, and collection variables.

Imported endpoints use synthetic paths such as `GET /users/{id}`. Sensitive headers such as `Authorization` and `Cookie` are not copied into endpoint definitions. If `role` is omitted, the first configured role is used.

Imported observed traffic influences policy in `hybrid` mode. If `policy.mode` is omitted, configuring imports switches the default to `hybrid`. Preview an import with:

```bash
node dist/cli.js import --type har --file capture.har \
  --base-url https://api.example.com --role user
```

## roles

Each role gets a name and an auth definition.

```yaml
roles:
  admin:
    auth:
      type: bearer
      token: "{{env:ADMIN_TOKEN}}"
    headers:
      x-api-version: "2024-01-01"
```

Supported auth types:

```yaml
# Bearer token
auth: { type: bearer, token: "{{env:TOKEN}}" }

# API key in a header
auth: { type: apiKey, in: header, name: X-API-Key, value: "{{env:KEY}}" }

# API key in a query string
auth: { type: apiKey, in: query, name: api_key, value: "{{env:KEY}}" }

# Cookies
auth: { type: cookie, cookies: { session: "{{env:SESSION}}" } }

# HTTP Basic
auth: { type: basic, username: "{{env:USER}}", password: "{{env:PASS}}" }

# No authentication
auth: { type: none }
```

Extra headers are merged after authentication.

## Secrets

Use environment references instead of literals:

```yaml
token: "{{env:ADMIN_TOKEN}}"
```

Provide values through the environment:

```bash
ADMIN_TOKEN=... USER_KEY=... node dist/cli.js run -c scan.config.yaml
```

PowerShell:

```powershell
$env:ADMIN_TOKEN = "..."
$env:USER_KEY = "..."
node dist/cli.js run -c scan.config.yaml
```

Node 20.6+ can load a `.env` file:

```bash
node --env-file=.env dist/cli.js run -c scan.config.yaml
```

`.env`, `reports/`, and local target workspaces are ignored by Git.

## policy

| Field | Description |
| --- | --- |
| `mode` | `authoritative` or `hybrid` |
| `infer` | `none`, `safe`, or `aggressive`; used by hybrid mode |
| `default` | `allow`, `deny`, or `unknown` |
| `rules` | Per-role allow and deny lists |
| `observed` | Optional observed-traffic evidence |
| `bypass` | Optional bypass probe settings |
| `denyStatuses` | Status codes that count as a denial; default `[401, 403, 404]` |
| `superRoles` | Roles expected to access other roles' objects |
| `coverage` | Endpoint patterns to test; empty means all |
| `bolaVars` | Resource variables eligible for BOLA replay; empty means all |

### Authoritative mode

Only explicit rules apply. Anything not allowed is expected to be denied.

```yaml
policy:
  mode: authoritative
  default: deny
  rules:
    - role: user
      allow:
        - GET /me
```

### Hybrid mode

Manual rules first, then observed traffic, then inference, then the default.

```yaml
policy:
  mode: hybrid
  infer: safe
  default: unknown
  observed:
    file: ./observed.json
    allowStatuses: [200, 201, 204]
    denyStatuses: [401, 403, 404]
  rules: []
```

Create observed-traffic evidence from a safe discovery run:

```bash
node dist/cli.js run -c scan.config.yaml --safe --record-observed observed.json
```

Observed traffic is evidence, not policy. Successful deny probes are not recorded because they may be bugs.

### Coverage

Limit the scan to specific endpoints:

```yaml
policy:
  coverage:
    - GET /users
    - GET /users/*
    - DELETE /users/*
```

Run `validate` to see which rules match no endpoint.

### Pattern matching

Rules use the OpenAPI method and path:

```yaml
allow:
  - GET /users
  - GET /users/{id}
  - DELETE /users/*
```

`*` matches the rest of the path. Deny wins over allow.

## BOLA testing

BOLA needs a resource ID owned by another role. Create one with a setup request and extract its ID:

```yaml
extract:
  - endpoint: POST /pets
    jsonpath: $.id
    name: petId
    scope: role
```

`scope: role` keeps the value private to the role that created it. `scope: global` shares one value across roles.

Seed existing resources instead:

```yaml
resources:
  - var: petId
    owner: alice
    value: 1001
```

Roles in `superRoles` are expected to access other roles' resources and are not reported for BOLA.

## Request overrides

Use `requests` to make setup payloads valid:

```yaml
requests:
  "POST /pets":
    body:
      name: "scan-{{role}}"
    query:
      dryRun: false
    headers:
      x-test-run: "true"
```

Set `skip: true` to exclude an endpoint.

## Authorization bypass probes

Bypass mode retries endpoints that should be denied using path variants, proxy headers, and HTTP verb tampering:

```bash
node dist/cli.js run -c scan.config.yaml --bypass
```

Default path variants include trailing slash, duplicate slash, case changes, `;.json`, `.json`, `%2F`, `/./`, `..;/`, `%2e`, and `%00`. Default headers include forwarding and rewrite headers such as `X-Forwarded-For`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, `X-Forwarded-Proto`, and `Forwarded`. GET endpoints are also retried as `HEAD` and `OPTIONS`.

Override them under `policy.bypass`:

```yaml
policy:
  bypass:
    enabled: true
    pathVariants: [trailing-slash, dot-segment, path-traversal, encoded-dot, null-byte]
    methods: [head, options]
    headers:
      x-original-url: "{path}"
      forwarded: "for=127.0.0.1;proto=https;host=localhost"
    allowWrites: false
```

`{path}` and `{method}` in a header value are replaced with the endpoint path and method. Empty arrays disable that category.

Write endpoints are excluded by default. Include them explicitly:

```bash
node dist/cli.js run -c scan.config.yaml --bypass-writes
```

`--bypass-writes` cannot be combined with `--safe`. Use it only on systems you are authorized to test.

## defaults

```yaml
defaults:
  timeoutMs: 15000
  concurrency: 4
  followRedirects: false
```
