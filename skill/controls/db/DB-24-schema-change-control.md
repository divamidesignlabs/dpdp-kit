# Control DB-24: Schema Change Control (every database change is reviewed, approved and traceable)

**DPDP:** DPDP Rules 2025 r.6(1)(g) "appropriate technical and organisational measures to ensure effective observance of such security safeguards" and r.6(1)(b) access control. Change control is an engineering interpretation of these.
**Type:** Process (migrations, CI/CD, DBA approval)
**Bindings:** `migrationTool`, `migrationDir`, `migrationPipeline`, `changeApprovers`, `piiColumnRegister`, `ddlAuditSource`
**Related controls:** SKILL.md "Database safety" (rule for Claude in every control), 21 Secure SDLC, DB-03 Least privilege access, DB-07 DB audit logging, DB-11 Data minimization, DB-21 DB data flow map, DB-01 TDE encryption at rest

## Requirement

What the law asks: security safeguards that stay effective (r.6(1)(g)) and controlled access to computer resources (r.6(1)(b)).
What the control means in the app: no one changes a production schema by hand. Every DDL change is a versioned
migration in the repo, reviewed by a DBA (and by the data owner when it adds or changes personal data), applied
by the pipeline with a dedicated deploy identity, and visible in the DDL audit log. The application never changes
its own schema at start-up, and automated tools, AI coding agents included, propose changes through the same review
instead of applying them.

## Decide before building

Ask the user; do not guess. Record the answer in `.dpdp-kit/project-bindings.md` under "Decisions".
- Migration tool — reuse what the repo has (TypeORM/Prisma/Knex migrations, Flyway, Liquibase, EF Core, Oracle SQL scripts). Default: the existing one.
- Who approves — Default: one DBA for every migration; plus data owner/DPO contact when a migration adds a PII column, table or new data category.
- Emergency changes — Default: allowed with a break-glass account, written within 24 hours as a migration and reviewed after the fact.

## Rules

- Production DDL runs only through `migrationPipeline` using a deploy role; app and human accounts have no DDL rights (DB-03). — why: hand changes skip review and drift from code.
- Migrations live in `migrationDir`, are versioned, immutable once applied, and include a down/rollback or a written rollback plan.
- A PR adding a migration needs DBA approval (CODEOWNERS on `migrationDir`). — why: makes review enforceable, not voluntary.
- A migration that adds or changes a personal-data column states purpose and category, updates `piiColumnRegister` and DB-21, and justifies the field (DB-11).
- New PII columns that need field-level encryption or masking get it in the same change; columns covered by DB-10 masking scripts are added to them.
- NEVER `DROP`/`TRUNCATE` personal-data tables to "clean up" outside DB-12/DB-13; destructive migrations need a backup check first.
- Data migrations (UPDATE/backfill on PII) follow the same review; no ad-hoc scripts against prod.
- DDL is captured by audit logging (DB-07) and compared against applied migrations.
- Application start-up code never changes the schema: no DDL, no ORM auto-sync, no migration run on boot. Start-up
  may check the applied migration version and refuse to start when it is behind. — why: start-up changes skip
  review, run with the app's own account (which then needs DDL rights, against DB-03), and can drop data with no
  backup check.
- Automated tools (AI coding agents, scripts, bots) follow the same path as people: they write migrations and open a
  pull request; they do not apply them to production or any shared database. Anything else they run against a
  database needs approval for that operation, database and environment (SKILL.md "Database safety"). — why: an
  agent with database access can otherwise skip DBA review, the PII register and the backup check.

## Implementation steps

1. Confirm `migrationTool` and that prod is only migrated from the pipeline; remove DDL grants from other accounts.
2. Add CODEOWNERS for `migrationDir` with `changeApprovers`; protect the branch (control 21).
3. Add a PR check that flags new PII-looking columns and requires the register update.
4. Wire `migrationPipeline` with a manual approval gate for production.
5. Monthly: compare `ddlAuditSource` with the migration history; investigate drift.
6. Move any schema creation or change out of start-up code into migrations; replace it with a version check that
   refuses to start.
7. Give automated tools and AI agents no DDL or write grants on shared databases; record in
   `.dpdp-kit/project-bindings.md` that agent-written migrations go through the same pull request and pipeline.

## Deliverable

```text
# .github/CODEOWNERS
/apps/**/migrations/   @org/dba-team
/db/migrations/        @org/dba-team
```

```yaml
# PR gate (shape): flag PII-looking columns in new migrations
- name: PII column check
  run: |
    git diff --name-only origin/main... -- '**/migrations/**' | xargs -r grep -niE \
      'email|phone|mobile|dob|birth|aadhaar|pan|address|name|diagnosis|bank|ifsc' \
      && echo "::warning::PII-like column changed: update piiColumnRegister and DB-21" || true
```

```markdown
# Migration PR checklist
- [ ] Rollback plan / down migration
- [ ] Personal data added or changed? Purpose: __ Category: __ Register updated
- [ ] Encryption/masking applied where required; DB-10 masking script updated
- [ ] DBA approval  - [ ] Data owner approval (if PII)
```

## Verify

- [ ] Only the deploy role has DDL privileges in production.
- [ ] Every production schema version maps to a merged, approved migration.
- [ ] DDL audit log for the last month has no changes outside the pipeline (or each has a break-glass record).
- [ ] New PII columns in the last quarter appear in `piiColumnRegister`.
- [ ] No start-up path changes the schema: search start-up code for DDL, ORM sync and migrate calls (none outside
      tests on throwaway databases); start the app against a database one migration behind and confirm it refuses to
      start instead of migrating.
- [ ] Every change applied to production and shared databases came through `migrationPipeline` (migration history
      and DDL audit show the deploy role, not an agent, bot or personal account); agent-written migrations appear
      only as approved pull requests.

## Evidence for audit

- CODEOWNERS and branch protection settings.
- Sample approved migration PRs with checklist.
- DDL audit vs migration history reconciliation.
- Start-up code search result and the "one migration behind" start-up refusal.
- Database grants showing automated tools and agents have no DDL or write rights on shared databases.
