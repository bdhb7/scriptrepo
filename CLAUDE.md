# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

ScriptRepo (`scriptrepo`, prefix `sr_`) is a self-hosted repository for shell/PowerShell/Python scripts. Users can share scripts, approve them for public use, and run them with one-liners (`curl | bash`, `irm | iex`). Requirements and progress are tracked in `docs/PDR.md`, and the security posture in `docs/ASVS-L2.md`. The user writes in Vietnamese. Write user-facing reports in Vietnamese and keep code and comments in English.

## Commands

Everything runs in Docker; the host has no Python or Node toolchain. On this machine, prefix docker commands with `sg docker -c "..." < /dev/null`.

```bash
# Dev stack (project name scriptrepo-dev). SPA :5173, API :8000, raw :8001, Mailpit UI :8025
docker compose -f docker-compose.dev.yml up -d db mailpit
docker compose -f docker-compose.dev.yml up -d app raw worker frontend

# Backend tests (real PostgreSQL, database scriptrepo_test; ENV=test is enforced)
docker compose -f docker-compose.dev.yml run --rm backend-test
docker compose -f docker-compose.dev.yml run --rm backend-test pytest tests/test_raw.py::test_name -x
docker compose -f docker-compose.dev.yml run --rm backend-test ruff check .

# Frontend (pnpm 10, inside the frontend container or node:22 image)
docker compose -f docker-compose.dev.yml exec frontend pnpm typecheck
docker compose -f docker-compose.dev.yml exec frontend pnpm test            # vitest run
docker compose -f docker-compose.dev.yml exec frontend pnpm vitest run src/lib/oneliners.test.ts
docker compose -f docker-compose.dev.yml exec frontend pnpm build

# New migration (runs as sr_migrator)
docker compose -f docker-compose.dev.yml exec app alembic revision -m "..."

# CLI
docker compose -f docker-compose.dev.yml exec app python -m app.cli create-admin --email ... [--invite]
docker compose -f docker-compose.dev.yml exec app python -m app.cli verify-audit
```

Production: `docker-compose.yml` reads `.env`, which you create from `.env.example`. Backups run with `docker compose --profile tools run --rm backup`, and `deploy/backup/restore.sh` restores them into the `scriptrepo_restore_test` database by default. `.github/workflows/ci.yml` shows how each security scanner is invoked: Bandit, Semgrep, pip-audit, pnpm audit, gitleaks, Trivy and ZAP (rules in `.zap/rules.tsv`). Ignore lists live in `.trivyignore` and `.gitleaks.toml`.

pytest turns `DeprecationWarning` raised from `app.*` into errors. For SQLAlchemy 2.1, use `any_(col)` instead of `col.any()` and pass `is_comparison=True` to custom `.op()` calls.

## Architecture

**Four backend processes, one codebase** (`backend/app`, FastAPI + sync SQLAlchemy 2.1 + psycopg3):

- `app.main:create_app`: the API under `/api/*`, used by the SPA. Routers live in `app/api/`, business logic in `app/services/`, and auth/crypto primitives in `app/security/`.
- `app.raw:create_app`: the raw script endpoint `GET /r/{slug}[@version]`. It runs on a **separate domain** (`RAW_BASE_URL`) under the **`sr_raw` DB role**.
  - It never touches sessions or cookies.
  - It authenticates with `?t=` share tokens or `Bearer sr_...` API tokens.
  - `sr_raw` has column-level SELECT only, so raw queries must name their columns explicitly. Never load ORM `User` entities there.
- `app.worker`: drains `email_outbox` and `webhook_outbox`, and runs periodic cleanup. The other processes never send email inline; they insert rows into these outbox tables.
- `migrate` (production only): runs `alembic upgrade head` once as `sr_migrator`. This is the only process with DDL rights.

**DB roles** (`deploy/postgres/init/01-roles.sh` plus grants in migrations):

- `sr_migrator` owns the schema.
- `sr_app` has DML only. `audit_log` is append-only, enforced by triggers.
- `sr_raw` is read-only plus counter updates.

When adding a table that the raw endpoint needs, add the `sr_raw` grant in the migration.

**Security model**

- Server-side sessions use `__Host-` cookies. CSRF protection is a signed double-submit token (`__Host-sr_csrf` cookie echoed in a header) plus an Origin check against `PUBLIC_BASE_URL` (`app/security/csrf.py`).
- TOTP secrets are AES-GCM-encrypted with keys HKDF-derived from `SECRET_KEY`. Recovery codes and email OTPs are HMAC'd with keys derived the same way, so rotating `SECRET_KEY` invalidates them.
- WebAuthn passkeys are supported.
- The audit log is a hash chain (`services/audit.py`), verified with `cli verify-audit`.
- Client IP comes from `X-Forwarded-For` only when the peer is in `TRUSTED_PROXIES`.

**Script versions**

- Versions are immutable.
- A public version requires admin approval. Self-approval is off unless `ALLOW_SELF_APPROVAL` is set.
- Only versions that were never public get pruned. A deleted version returns 410 on the raw endpoint.
- Share links default to 7 days and are capped at 90.
- Saving a script runs a secret scan (`security/secret_scan.py`).
- Search uses `pg_trgm` on folded names plus a tsvector.

**Logging**: logs are structured JSON (`app/logging.py`). Never log passwords, tokens, OTPs, secrets or query strings. The Caddy access log redacts the query string and drops the Referer, Cookie and Authorization headers. `tests/test_logging.py` checks this.

**Frontend** (`frontend/`): React 19, Vite 6, Tailwind v4, TanStack Query, react-router 7, and i18next (`src/i18n/vi.json`, `src/i18n/en.json`; add every string to both).

- All API calls go through `src/api/client.ts`, which handles the CSRF header.
- The production CSP allows no inline scripts. Keep scripts as external files (for example, the theme init script). Inline styles are allowed.

**Deployment** (`deploy/`, `docker-compose.yml`)

- Caddy terminates TLS. `SR_TLS_MODE` selects acme, internal or files.
- Caddy serves the built SPA and proxies `/api` to `app:8000` and the raw domain to `raw:8001`. It also serves `/.well-known/security.txt`. The SPA security headers are set in Caddy; the API sets its own headers.
- All containers run non-root with `read_only`, `cap_drop: ALL` and `no-new-privileges`.
- The DB sits on an internal-only network.
- Each service receives only the secrets it needs. Secrets come only from `.env`; never hard-code them.

## Workflow conventions

- Pin dependency versions exactly: `uv.lock`, exact versions in `package.json`, and image tags.
- End each unit of work by running the backend and frontend tests and the relevant scanners, then make one commit.
- The repo has no git remote yet.
