<p align="center">
  <img src="assets/authzilla-logo.png" alt="Authzilla logo" width="260" />
</p>

<h1 align="center">Authzilla</h1>

<p align="center">
  Find broken access control in OpenAPI APIs.
</p>

Authzilla takes a set of role credentials, calls every endpoint in an OpenAPI spec as each role, and reports where the API lets someone do more than it should. It finds **BAC** (vertical privilege escalation) and **BOLA** (broken object-level authorization) issues.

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
| `npm run build` | Build the CLI |
| `node dist/cli.js run -c <config>` | Run a scan |
| `node dist/cli.js validate -c <config>` | Check config and policy coverage without sending requests |
| `node dist/cli.js gui` | Open the local web dashboard |

`run` exits with code `2` when it finds issues, making it usable in CI.

## What it checks

- **BAC** — a role reaches an endpoint that policy says it must not reach.
- **BOLA** — a role reads or changes another role's object.
- **Bypass** — path variants or proxy headers get around an expected denial.
- **Policy gaps** — endpoints with no allow or deny decision.

## Documentation

- [Configuration](docs/configuration.md) — auth, policy, BOLA setup, request overrides, bypass
- [Usage](docs/usage.md) — all CLI options, GUI, reports, CI, troubleshooting
- [Safety](docs/safety.md) — authorization, secrets, and responsible use

## Project layout

```text
src/        scanner implementation
examples/   intentionally vulnerable Petstore demo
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
```

## License

MIT — see [LICENSE](LICENSE).
