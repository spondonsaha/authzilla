# Usage

## Build

```bash
npm install
npm run build
```

Development mode runs TypeScript directly:

```bash
npm run dev -- run -c scan.config.yaml
```

## Run a scan

```bash
node dist/cli.js run -c scan.config.yaml
```

Use the demo config:

```bash
node dist/cli.js run -c examples/scan.config.yaml
```

GraphQL demo:

```bash
npm run mock:graphql
# second terminal
npm run demo:graphql
```

GraphQL introspection can replace a manual operations document:

```yaml
target:
  baseUrl: https://api.example.com
  graphql:
    endpoint: /graphql
    introspection: true
```

### Options

| Option | Description |
| --- | --- |
| `-c, --config <file>` | Scan config file, default `scan.config.yaml` |
| `-s, --spec <file>` | Override the OpenAPI path or URL |
| `-o, --out <dir>` | Report output directory, default `reports` |
| `--only <patterns...>` | Only endpoints matching method, path, or key |
| `--roles <roles...>` | Only these roles |
| `--concurrency <n>` | Max concurrent requests |
| `--timeout <ms>` | Request timeout |
| `--dry-run` | Build the plan without sending requests |
| `--safe` | Skip state-changing methods during deny and BOLA probes |
| `--no-bola` | Skip horizontal BOLA probes |
| `--bypass` | Retry deny-expected endpoints with path, header, and method variants |
| `--bypass-writes` | Include write endpoints in bypass probes; requires safe mode off |
| `--matrix` | Print the role-by-endpoint status table |
| `--json` | Print JSON to stdout |
| `--no-html` | Skip the HTML report |
| `--record-observed <file>` | Save observed allow/deny evidence |
| `--verbose` | Show progress and evidence |

Examples:

```bash
# One endpoint, two roles
node dist/cli.js run -c scan.config.yaml \
  --only "GET /users" \
  --roles admin user

# Read-only first pass
node dist/cli.js run -c scan.config.yaml --safe

# Bypass probes on read endpoints
node dist/cli.js run -c scan.config.yaml --bypass

# Probe common specs without a scan
node dist/cli.js discover -c scan.config.yaml --json
```

## Discover an OpenAPI document

```bash
node dist/cli.js discover -c scan.config.yaml
```

Probes the configured discovery paths, or `/openapi.json`, `/swagger.json`, and `/v3/api-docs`. Use `--path` to override the paths and `--json` for machine-readable output. `discover` sends unauthenticated GET requests unless `target.discovery.headers` is set.

## Import HAR or Postman traffic

```bash
node dist/cli.js import --type har --file capture.har \
  --base-url https://api.example.com --role user
```

```bash
node dist/cli.js import --type postman --file collection.json \
  --config scan.config.yaml
```

The command prints extracted endpoints, observed events, and starter variables. Add `--out imported.json` to save the result, or `--json` to print it. Sensitive headers are not copied.

## Validate a config

```bash
node dist/cli.js validate -c scan.config.yaml
```

This loads the config and endpoints, shows policy coverage, and lists rules that match no endpoint. It does not run scan probes, but discovery and GraphQL introspection may send requests when enabled.

## GUI

```bash
npm run gui
```

Or after building:

```bash
node dist/cli.js gui --config-dir .
```

The GUI binds to `127.0.0.1:4700` by default. Use `--port` and `--host` to change it.

## Reports

Each run writes:

```text
reports/<name>/bac-report-<timestamp>.json
reports/<name>/bac-report-<timestamp>.html
```

Reports include request and response evidence. They may contain tokens, personal data, or production response bodies. Treat them as sensitive and do not commit reports from real systems.

The demo report is safe because it comes from the local mock API.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed with no findings |
| `1` | Configuration or runtime error |
| `2` | Scan completed with findings |

Use this in CI:

```bash
node dist/cli.js run -c scan.config.yaml --safe --no-html
```

## Troubleshooting

### `Missing environment variable(s) referenced by config`

Set the variables referenced by `{{env:NAME}}` in the config.

### Requests go to the wrong path

`baseUrl` is the origin. If the OpenAPI paths already include `/api/v2`, do not add it to `baseUrl`.

### Everything looks denied

Check `policy.denyStatuses`. By default, `401`, `403`, and `404` count as denial. `404` is treated as a valid way to hide another tenant's object.

### Demo port is already in use

Set another port:

```powershell
$env:PORT = "8788"
npm run mock
```

Then update `target.baseUrl` in the config.

### Too many requests or rate limits

Lower concurrency:

```bash
node dist/cli.js run -c scan.config.yaml --concurrency 1
```

### BOLA checks are skipped

BOLA needs a resource ID. Add an `extract` rule or seed a resource in the config. See [configuration](configuration.md#bola-testing).
