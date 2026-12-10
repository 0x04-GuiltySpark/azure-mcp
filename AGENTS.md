# Streaming Tech Azure MCP development

This Python service exposes read-only, subscription-bound Azure Resource Manager (ARM) reporting sessions over stateless Streamable HTTP. `server.py` starts the FastMCP ASGI service; `src/configuration.py` loads settings, `profiles.toml` and matching RSA PEM snapshots from `/config/.azure`; `src/sessions.py` manages isolated in-memory `CertificateCredential` and ARM HTTP sessions; `src/operations.py` defines the reviewed GET-only ARM catalogue and strict URL/`nextLink` validation; `src/queries.py` runs bounded pagination and local container-log capping; `src/exports.py` writes symlink-safe private JSONL exports; `src/http_boundary.py` provides the shared `SanitisedHTTP` ASGI middleware; and `src/security.py` owns credential/URL redaction and sanitised logging. See [README.md](README.md) for setup, [docs/azure-setup.md](docs/azure-setup.md) for optional Azure provisioning and [docs/tools.md](docs/tools.md) for tool contracts.

Use Docker from the repository root:

```bash
docker build --target test -t azure-mcp:test .
docker build --target runtime -t ghcr.io/streaming-tech/azure-mcp:latest .
```

The test target runs Ruff formatting, Ruff linting and pytest as the non-root runtime user. The runtime target imports the application as that user.

Follow the Ruff and pytest configuration in `pyproject.toml`: Python 3.12+, LF line endings, 100-character line length and locked `uv.lock` dependencies. Add focused pytest coverage for changed behaviour, using synthetic certificates, mocked `httpx` ARM responses and real local HTTP checks without live Azure credentials. Keep `src/http_boundary.py` aligned with other Streaming Tech Python MCP sidecars so HTTP boundary fixes remain easy to share. Make focused changes and preserve unrelated work.

Before publishing a branch or PR, review every proposed commit for code quality and plain language, including identifiers, comments, documentation, test names and commit messages. Describe the actual operation or behaviour and remove vague claims and unnecessary terminology. Keep PR descriptions brief and focused on the problem and solution.

Keep implementation, documentation and tests independent of specific customers, deployment names and real Azure tenant, subscription or client credentials. Preserve dedicated-file RSA certificate isolation, no `DefaultAzureCredential` or ambient providers, the reviewed GET-only ARM catalogue, strict `nextLink` and path validation, disabled HTTP redirects, pre-truncation secret redaction, streaming SSE pass-through in `SanitisedHTTP` and symlink-safe export writes.
