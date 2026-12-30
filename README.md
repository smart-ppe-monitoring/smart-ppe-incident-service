# smart-ppe-incident-service

Safety violation ingestion, incident lifecycle management, human review (True/False Alarm), evidence integrity, and Transactional Outbox (`:8893` · `ppe_incident_db`) for **Smart PPE Monitoring**.

> Part of [`smart-ppe-monitoring`](https://github.com/smart-ppe-monitoring). See [`smart-ppe-infra`](https://github.com/smart-ppe-monitoring/smart-ppe-infra) ([Vietnamese overview](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/README.vi.md)) and [ADR-002: Database-per-Service & Transactional Outbox](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/docs/adr/002-database-per-service-and-transactional-outbox.md).

## Ownership & Responsibilities

- **Port / Database:** `:8893` · PostgreSQL 16 (`ppe_incident_db`, Prisma ORM, native UUIDv7 PKs)
- **Dynamic Violation Ingestion:** Accepts AI violation events via Kafka/internal HTTP, validates rule codes against `RULE_CODE_REGEX` and catalog metadata, and stores `ruleCategory`, `zoneId`, `violationCodes[]`, and `modelVersionId`.
- **Idempotency & Zero-Loss Events:** Enforces `@unique` on `violationId` (handling `P2002` safely) and persists state-change events in `outbox_events` inside the same ACID transaction before relay to Kafka.
- **Evidence Security & Review Workflow:** Enforces site-scoped access (anti-BOLA/IDOR), validates `storageKey` prefixes to prevent cross-tenant substitution, cleans up MinIO objects on delete, and supports SHA-256 integrity checks.
- **Auth & Architecture:** Offline RS256 JWKS verification + Redis revocation check; fail-closed assignment checks; 5-layer module layout.

## Local Setup & Verification

```bash
pnpm install
cp .env.example .env
pnpm run prisma:generate
pnpm run db:migrate:deploy
pnpm dev
```

```bash
pnpm exec tsc --noEmit
pnpm run build
pnpm test
```
