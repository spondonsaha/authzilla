<p align="center">
  <img src="assets/authzilla-logo.png" alt="Authzilla logo" width="260" />
</p>

<h1 align="center">Authzilla</h1>

A small, config-driven authorization scanner for OpenAPI APIs.

Authzilla takes a set of role credentials, walks every endpoint in an OpenAPI spec, and checks whether each role can reach what your policy says it should. It reports **BAC** (vertical privilege escalation) and **BOLA** (broken object-level authorization) findings as JSON and HTML.

It is designed for local testing, CI checks, and authorized security work against APIs you own or have permission to test.

## What it does

- Loads roles once and probes each endpoint as every role.
- Compares live responses against a per-role allow/deny policy.
- Creates resources, extracts IDs from responses, and replays them across roles to test BOLA.
- Records observed traffic to bootstrap a policy when you do not have a matrix yet.
- Tests authorization bypasses such as path normalization and proxy headers.
- Produces a console summary, a role-by-endpoint access matrix, and JSON/HTML reports.

## Requirements

- Node.js 18 or newer (Node 20.6+ if you use `node --env-file`)
- npm

## Quick start

```bash
git clone <your-repo-url> authzilla
cd authzilla
npm install
```

Start the intentionally vulnerable demo API in one terminal:

```bash
npm run mock
```

Run the scanner in a second terminal:

```bash
npm run demo
```

The demo should report BOLA and BAC findings. Reports are written to `reports/`.

On Windows PowerShell, use `npm.cmd` instead of `npm` if script execution is blocked.

## Commands

```bash
# Run a scan
node dist/cli.js run -c scan.config.yaml

# Validate config and policy coverage without sending requests
node dist/cli.js validate -c scan.config.yaml

# Open the local web dashboard
node dist/cli.js gui --config-dir .

# Development mode (no build required)
npm run dev -- run -c scan.config.yaml
```

Build first if you are using `dist/cli.js`:

```bash
npm run build
```

### Useful scan options

```bash
node dist/cli.js run -c scan.config.yaml \
  --out reports/my-api \
  --matrix \
  --concurrency 4 \
  --only "GET /users" "DELETE /users/{id}" \
  --roles admin user
```

| Option | Purpose |
| --- | --- |
| `--safe` | Skip state-changing requests during deny and BOLA probes |
| `--no-bola` | Disable horizontal BOLA probes |
| `--bypass` | Retry deny-expected endpoints with path and header bypass variants |
| `--bypass-writes` | Include write endpoints in bypass probes; cannot be combined with `--safe` |
| `--record-observed <file>` | Save observed allow/deny evidence for later hybrid runs |
| `--dry-run` | Build the plan without sending requests |
| `--matrix` | Print the role-by-endpoint status table |
| `--json` | Print JSON to stdout |
| `--no-html` | Skip the HTML report |

Exit code is `2` when findings exist, `1` on configuration/runtime errors, and `0` otherwise. This makes it usable as a CI gate.

## Configuration

Authzilla reads YAML or JSON. Start from `examples/scan.config.yaml`.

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

`baseUrl` is the server origin. If your OpenAPI paths already include a prefix such as `/api/v2`, do not add it to `baseUrl` again.

### Authentication

Supported role auth types:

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

Add extra headers per role when an API needs them:

```yaml
roles:
  admin:
    auth: { type: bearer, token: "{{env:ADMIN_TOKEN}}" }
    headers:
      x-api-version: "2024-01-01"
```

### Secrets

Keep credentials out of the config and out of Git:

```yaml
token: "{{env:ADMIN_TOKEN}}"
```

Then provide the values through the environment:

```bash
ADMIN_TOKEN=... USER_KEY=... node dist/cli.js run -c scan.config.yaml
```

On PowerShell:

```powershell
$env:ADMIN_TOKEN = "..."
$env:USER_KEY = "..."
node dist/cli.js run -c scan.config.yaml
```

A local `.env` file works with:

```bash
node --env-file=.env dist/cli.js run -c scan.config.yaml
```

`.env` and `reports/` are ignored by Git by default.

## Policy modes

### Authoritative

Only the explicit rules apply. Anything not allowed for a role is expected to be denied.

```yaml
policy:
  mode: authoritative
  default: deny
  rules: []
```

### Hybrid

Use manual rules first, then observed traffic, then inference, then the default.

```yaml
policy:
  mode: hybrid
  infer: safe          # none | safe | aggressive
  default: unknown
  observed:
    file: ./observed.json
    allowStatuses: [200, 201, 204]
    denyStatuses: [401, 403, 404]
  rules: []
```

To create observed-traffic evidence from a safe discovery run:

```bash
node dist/cli.js run -c scan.config.yaml --safe --record-observed observed.json
```

Observed traffic is evidence, not a policy. Successful deny probes are deliberately not recorded because they may be bugs.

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

## BOLA testing

BOLA checks need a resource ID that belongs to another role. Create one with a setup request and extract its ID:

```yaml
extract:
  - endpoint: POST /pets
    jsonpath: $.id
    name: petId
    scope: role
```

`scope: role` keeps the extracted value private to the role that created it. `scope: global` shares one value across roles.

You can also seed existing resources:

```yaml
resources:
  - var: petId
    owner: alice
    value: 1001
```

Roles in `superRoles` are expected to access other roles' resources and are not reported for BOLA.

## Request overrides

Use `requests` to make setup payloads valid for a specific endpoint:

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

Bypass mode retries endpoints that should be denied using path variants and proxy headers:

```bash
node dist/cli.js run -c scan.config.yaml --bypass
```

Write endpoints are excluded by default. To include them:

```bash
node dist/cli.js run -c scan.config.yaml --bypass-writes
```

Use this only against systems you are authorized to test.

## GUI

After building:

```bash
npm run build
node dist/cli.js gui --config-dir .
```

Open the URL printed in the terminal. The GUI lets you pick a config, choose output settings, and start a scan.

## Reports

Each run writes:

- `reports/<name>/bac-report-<timestamp>.json`
- `reports/<name>/bac-report-<timestamp>.html`

Reports include request and response evidence. Treat them as sensitive test data: they may contain tokens, personal data, or production response bodies. Do not commit reports from real systems.

The demo report is safe to keep because it comes from the local mock API.

## Safety and authorization

Use Authzilla only on APIs you own or have explicit permission to test. The bundled demo is intentionally vulnerable and runs locally.

For real targets:

- Prefer test accounts and disposable resources.
- Use `--safe` first to avoid writes.
- Do not run write or bypass probes without authorization.
- Do not upload raw reports or credentials to GitHub.
- Follow the target's rules of engagement and disclosure policy.

## Development

```bash
npm run typecheck
npm run build
npm run demo
```

Project layout:

```text
src/        scanner implementation
examples/   intentionally vulnerable Petstore demo
web/        GUI frontend
assets/     logo and static assets
reports/    generated reports (ignored by Git)
```

## License

MIT — see [LICENSE](LICENSE).
