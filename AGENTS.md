# Engineering instructions for this repository

Read `PROJECT_STATUS.md`, `ARCHITECTURE.md`, `DECISIONS.md`, `REQUIREMENTS.md`, and the relevant module documents before editing. The original signed-off scope is the specification in `docs/`; preserve all requirements, including every business template. Use the existing Git history rather than recreating the project.

## Current gate

The foundation slice passed GitHub Actions run 50047779809 on 17 December 2026 (10 unit tests and all integration checks). Phase 1B identity/access foundations are next; preserve and rerun the foundation regression suite with each increment. Keycloak self-hosted and modular OIDC architecture are approved (DEC-009–019). Cross-organization membership policy remains pending. Preserve backend-owned authorization and separate tenant databases; no paid authentication dependency without explicit approval. Current increment: PR #10 session lifecycle database capability verified and merged (63 tests, 12 foundation/EF smoke markers, live Keycloak checks). PR #11 adds provider logout barrier and concurrent transaction tests; await full CI before merge or advancing. No admin client until mandatory MFA is verified. Do not claim a green test result unless actually observed. A foundation pass is not approval of the entire core phase or production readiness.

## Continuous development

- Implement in small, reviewable increments following `ROADMAP.md` and documented dependencies. Routine technical choices are delegated; ask the founders only for material product, accounting, legal, commercial, cost or architecture decisions or blockers that cannot be resolved. At the end of each founder-facing progress update, explicitly state any action, approval or policy decision needed from them, recommended options, and which decisions can wait; if none, state that. Do not silently adopt pending policies.
- Build, run applicable unit, integration, security and regression tests; fix failures and rerun before advancing. Preserve existing behavior and test coverage; never disable a failing gate merely to get a pass.
- Record evidence (commands, results, commit and CI run reference), known bugs, incomplete work and the exact next step in `PROJECT_STATUS.md`, `TESTING.md` and `CHANGELOG.md` as appropriate. Do not treat skipped tests as passed.
- Use private GitHub repository, feature branches and reviewable pull requests; no force pushes, no committed credentials, no customer data, no production deployment or paid infrastructure without approval. Use disposable databases for testing. Do not bypass tenant isolation, branch permissions or financial integrity.
- Preserve approved centralized online-only modular monolith, ASP.NET Core/.NET and PostgreSQL, separate database per organization, restaurant-first rollout with all other templates retained. Respect independent accounting/legal/security review and real device testing requirements before commercial release.
