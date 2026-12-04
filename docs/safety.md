# Safety and responsible use

Authzilla is for testing APIs you own or have explicit permission to test.

## Before testing

- Confirm written authorization and the rules of engagement.
- Prefer test accounts and disposable resources.
- Start with `--safe` to avoid write requests.
- Do not run `--bypass-writes` unless the target owner has approved write testing.
- Treat spec discovery and GraphQL introspection as requests; they run during `validate` when enabled.
- Stop if you see unexpected production impact.

## Secrets

- Store credentials in environment variables or a local `.env` file.
- Do not put tokens in scan configs committed to Git.
- Do not paste tokens into reports, issues, screenshots, or chat.
- Rotate any credential that was exposed.

`.env`, `reports/`, and local target workspaces are ignored by Git, but ignored files can still be uploaded through a web interface. Check what you upload.

## Reports

Reports contain request and response evidence. They may include:

- Authentication tokens or cookies
- Personal data
- Internal IDs and URLs
- Production response bodies

Keep reports from real targets private. Do not attach them to public GitHub issues.

## Disclosure

If you find a vulnerability in a third-party service:

- Follow the provider's security/disclosure policy.
- Report privately first.
- Do not publish target names, evidence, or reproduction steps before coordination.
- Do not describe the finding as a public achievement unless the provider agrees.

The bundled Petstore demo is intentionally vulnerable and runs locally, so its results are safe to publish.

## Demo

The demo binds to `127.0.0.1:8787` and only accepts local connections. It is not intended to be exposed to the internet.
