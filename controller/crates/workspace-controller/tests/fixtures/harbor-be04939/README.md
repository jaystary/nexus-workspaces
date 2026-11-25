# Real `bind` Output Fixture (`harbor` at `be04939`)

<!-- Feature: WS-ENT-2, WS-ENT-1 -->

Offline contract fixture capturing the real `nexus-enterprise` `bind` output for the invented `harbor`
installation at `nexus-enterprise` `main` commit `be04939992f7a400909ebdce46bd48821f8fc6e2` (PR `#38`;
byte-for-byte identical to `stage1-host` `82a11b9baf4bef49c184ee8dfe9cd6218ba50a29`).

## Provenance

- **Source commit:** `nexus-enterprise` `main` `be04939992f7a400909ebdce46bd48821f8fc6e2`
- **Verbatim from `fixtures/installations/harbor/`:**
  - `tree/tombstones.yaml`
  - `tree/enterprise/nexus-enterprise.yaml`
  - `tree/adapters/bestand-adapter/adapter.yaml`
- **Real `bind` outputs generated at `be04939992f7a400909ebdce46bd48821f8fc6e2`:**
  - `tree/kernel/enterprise.generated.yaml` (includes `declarations.new_runs: {"leistungsanfrage": "7.1.0"}`
    alongside both `leistungsanfrage` `7.0.0`/`7.1.0` and `vertragsfrist` `7.0.0`, plus `signals`
    for lowered `bearbeitung:`/`beteiligte:` row subjects, `views`, `four_eyes`, `tables`, `bindings`,
    `adapters`, `flow`, `rule_sets`, `authority`, and `streams.reads: []`)
  - `tree/adapters/bestand-adapter/binding.json`
  - `tree/adapters/bestand-adapter/keys.json`
- **Full `workspaces/v1` schema expansions matching `harbor` coordinates:**
  - `tree/installation.yaml` (expands `fixtures/installations/harbor/installation.yaml` with required
    `workspaces/v1` capacity, identity, git, delivery, controller, registry, core, adapters, entry,
    host, storage, rings, sizes, pools, runtimes, snapshots, and `labelPrefix` fields while preserving
    the exact `harbor` factory, trust domain, issuer, `groupScheme`, `dataClasses`, and
    `hostedModelClearance`)
  - `tree/streams/unternehmen.yaml` (expands `fixtures/installations/harbor/streams/unternehmen.yaml`
    into a full `workspaces/v1` active kernel-integrated Stream declaration, with `boardItem: 1` added for `WS-COST-1`)
