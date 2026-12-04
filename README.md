<p align="center">
  <img src="assets/authzilla-logo.png" alt="Authzilla logo" width="260" />
</p>

<h1 align="center">Authzilla</h1>

<p align="center">
  Find broken access control in OpenAPI and GraphQL APIs.
</p>

Authzilla takes a set of role credentials, calls every REST endpoint or GraphQL operation as each role, and reports where the API lets someone do more than it should. It finds **BAC** (vertical privilege escalation) and **BOLA** (broken object-level authorization) issues. It can discover common OpenAPI paths, introspect GraphQL when enabled, import HAR/Postman traffic, and probe path, header, and HTTP-method bypasses.

Use it on APIs you own or have explicit permission to test.

## Quick start

```bash
git clone https://github.com/spondonsaha/authzilla.git
cd authzilla
npm install
```

Start the intentionally vulnerable demo API:

```bash
npm run mock
```

In a second terminal, run the scan:

```bash
npm run demo
```

You should see findings such as:

```text
CRITICAL  BOLA  GET /pets/{petId}  actor=bob owner=alice
HIGH      BAC   GET /admin/users  actor=alice
```

Reports are written to `reports/`.

### GraphQL demo

```bash
npm run mock:graphql
```

In a second terminal:

```bash
npm run demo:graphql
```

The demo runs 7 operations and reports BOLA on `GetPet` and `UpdatePet`, plus BAC on `AdminUsers`.

## Scan your own API

Create a config:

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
      type: bearer
      token: "{{env:USER_TOKEN}}"

policy:
  default: deny
  superRoles: [admin]
  rules:
    - role: admin
      allow:
        - GET /users
        - GET /users/{id}
    - role: user
      allow:
        - GET /me
        - GET /users/{id}
```

For GraphQL, use `target.graphql.operations` instead of `target.openapi`; with `graphql.introspection: true`, Authzilla can generate operations from the schema. Set `target.discovery.enabled: true` to probe `/openapi.json`, `/swagger.json`, and `/v3/api-docs`, or use `target.imports` to load HAR/Postman traffic. See [Configuration](docs/configuration.md) and [GraphQL](docs/graphql.md).

### Discovery, imports, and bypass

Discovery is used when `target.openapi` is omitted. Imports add endpoints plus observed traffic, and bypass probes retry expected denials with path, proxy-header, and `HEAD`/`OPTIONS` variants.

```yaml
target:
  baseUrl: https://api.example.com
  discovery:
    enabled: true
  imports:
    - type: har
      path: ./capture.har
      role: user

policy:
  bypass:
    enabled: true
```

```bash
node dist/cli.js discover -c scan.config.yaml
node dist/cli.js import --type har --file capture.har \
  --base-url https://api.example.com --role user
node dist/cli.js run -c scan.config.yaml --bypass
```

Then build and run:

```bash
npm run build
node dist/cli.js run -c scan.config.yaml --matrix
```

Keep tokens in environment variables, not in the config.

```bash
# Bash
ADMIN_TOKEN=... USER_TOKEN=... node dist/cli.js run -c scan.config.yaml

# PowerShell
$env:ADMIN_TOKEN = "..."
$env:USER_TOKEN = "..."
node dist/cli.js run -c scan.config.yaml
```

## Commands

| Command | What it does |
| --- | --- |
| `npm run mock` | Start the local vulnerable demo API |
| `npm run demo` | Scan the demo API |
| `npm run mock:graphql` | Start the local GraphQL demo |
| `npm run demo:graphql` | Scan the GraphQL demo |
| `npm run build` | Build the CLI |
| `node dist/cli.js run -c <config>` | Run a scan |
| `node dist/cli.js discover -c <config>` | Probe common OpenAPI locations |
| `node dist/cli.js import --type har --file <file>` | Import endpoints and observed traffic from HAR or Postman |
| `node dist/cli.js validate -c <config>` | Check config and policy coverage without running scan requests |
| `node dist/cli.js gui` | Open the local web dashboard |

`run` exits with code `2` when it finds issues, making it usable in CI.

## What it checks

- **BAC** — a role reaches an endpoint that policy says it must not reach.
- **BOLA** — a role reads or changes another role's object.
- **Bypass** — path variants, proxy headers, or `HEAD`/`OPTIONS` verb tampering get around an expected denial.
- **GraphQL** — named or introspection-generated queries and mutations, variable-driven BOLA, and `200` error responses treated as denials.
- **Discovery and imports** — OpenAPI probing, GraphQL introspection, and HAR/Postman endpoint extraction.
- **Policy gaps** — endpoints with no allow or deny decision.

## Documentation

- [Configuration](docs/configuration.md) — auth, policy, discovery, imports, BOLA setup, request overrides, bypass
- [GraphQL](docs/graphql.md) — operations, introspection, variables, BOLA, limitations
- [Technical reference](docs/technical.md) — architecture, scan lifecycle, policy, reports
- [Usage](docs/usage.md) — all CLI options, GUI, reports, CI, troubleshooting
- [Safety](docs/safety.md) — authorization, secrets, and responsible use

## Project layout

```text
src/        scanner implementation
examples/   intentionally vulnerable REST and GraphQL demos
web/        GUI frontend
assets/     logo and static assets
docs/       detailed documentation
reports/    generated reports (ignored by Git)
```

## Development

```bash
npm run typecheck
npm run build
npm run demo
npm run demo:graphql
```

## License

MIT — see [LICENSE](LICENSE).
