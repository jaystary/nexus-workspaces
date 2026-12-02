# Schemas

Strict JSON Schemas (Draft 2020-12, `additionalProperties: false` on every object) for workspace layer declarations and Zentrale service contracts (`SPEC.md` sections 4 and 7, `WS1b`).

## Declaration schemas

- `installation.schema.json`: `installation.yaml` (`SPEC.md` §§4.1–4.2, D10, W3, W21).
- `stream.schema.json`: `streams/<name>.yaml` (`SPEC.md` §§4.1, 4.3, D10, W1, W2, W3, W15, W21; forbids reserved `forgejo` and `realm-management` segments in `applicationRoles` and `terminal.roles`).
- `tombstones.schema.json`: `tombstones.yaml` (`SPEC.md` §§4.1, 4.6, W2).
- `budgets.schema.json`: `budgets.yaml` (`SPEC.md` §§4.1, 4.3, 9.8, `#137`, `WS-COST-6`).
- `adapter.schema.json`: `adapters/<adapter>/adapter.yaml` (`SPEC.md` §8.5, `WS-ENT-1`; optional `catalogBundleConfigMap.key` selecting single-file `catalog-sync` vs directory `sync-bundles`).
- `scheduler.schema.json`: `schedulers/<scheduler>/scheduler.yaml` (`SPEC.md` §8.6, `WS-ENT-3`).

## Zentrale service contract schemas

- `contracts/identity.schema.json`: OIDC discovery, audience-separated human tokens (D19) with `groupScheme`, unified Web + MCP canonical Realm Group claims via `oidc-group-membership-mapper` (`mcpHumanTokenClaims`), RFC 7523 static-JWKS client assertions, and admin JWKS CRUD API (`SPEC.md` §7.1).
- `contracts/git.schema.json`: HTTPS + OIDC Git remote, HMAC-SHA256 webhooks, author-attributed commit statuses, and PR `code`-change facts (`SPEC.md` §7.2, K6).
- `contracts/delivery.schema.json`: cluster registration, host and per-Stream projects, Matrix multi-source generator, non-cascading Applications, and `PreSync` hooks (`SPEC.md` §7.3, W19, W37).
- `contracts/registry.schema.json`: OCI distribution v2, host-node pull-by-digest, no path from Stream workloads (`SPEC.md` §7.4, W26, W32).

## Verification

`make pre-ci` meta-validates every `.schema.json` file (`check-rules`) and runs `schemas/tests/test_schemas.py` (`check-tests`).
