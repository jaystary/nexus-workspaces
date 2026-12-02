# Tier-2 Platform Ontology (`ontology/`)

Version-controlled home of the active, Cell-free **Tier-2 Platform Ontology** (`SPEC.md` §4.7, `WS-ONT-1`, `#142`).

## Four-Tier Ownership Contract

| Tier | Namespace / Format | Owner | Scope |
|---|---|---|---|
| **1. Universal** | `k:` (`https://nexus.example.org/kernel#`) | `nexus_v2/kernel/vocabulary/kernel.ttl` (read-only vendored pin at `fixtures/kernel-contract/kernel.ttl`, `nexus_v2@4b87c62`, advancing independently of the top-level `4e0317d5` binary handover pin under `O33` additive vocabulary rules) | Names, references, change kinds, modes, link kinds, instruction kinds, epoch vectors (`EpochVector`, `EpocheGesiegeltV1`), Hold v3 dispositions, WebAuthn credentials, and journal record shapes |
| **2. Platform** | `fleet:` (`https://fabrik.example.org/ontologie/fleet#`) | `nexus-workspaces/ontology/{platform.ttl,shapes/platform.ttl}` | `Factory` (grouping name only, `D1`/`D10`), `Stream`, `StreamTerminal` (`WS-UX-3a`: `terminal`, `cockpitSplitPane`, `allowNativeAttach`), `StreamDesktop` and `DesktopWorkVolume` (`WS-UX-4a`: `desktop`, `workVolume`, `codexMode`, `storageMode`, `routingJudge`), `PushBrokerProfile` and `PushBrokerCallerLabel` (`WS-NC-5`: `pushBroker`), `Task`, `BindingAdapter`, `DataClass`, `UsageKind` (`mcpu-s`, `mib-s`, `gib-h`, `node-s`), schema-aligned value sets, Tier-3 marks (`fleet:einstufung`, `fleet:personenbezogen`, `fleet:zeilenregel`, `fleet:feld`), and the five platform authority actions (`StartCapability`, `AnswerHold`, `CapabilityNutzen`, `CreateCapabilityRecord`, `UpdateCapabilityRecord`) |
| **3. Enterprise Domain** | `ex:` (or another enterprise's own namespace) | `nexus-enterprise/ontologie/` (or second enterprise repository) | Domain classes, shapes, value sets, and domain actions referencing Tier-2 `fleet:` marks without declaring Tier-1 `k:` or Tier-2 `fleet:` terms |
| **4. Per Installation** | `workspaces/v1` YAML (`installation.yaml`, `streams/<name>.yaml`, `tombstones.yaml`, `budgets.yaml`, `adapters/<adapter>/adapter.yaml`, `schedulers/<scheduler>/scheduler.yaml`), `enterprise/v1` YAML (`enterprise/<enterprise>.yaml`), and Helm values overlay (`kernel/enterprise.generated.yaml`) | Installation declaration repository | Concrete `installation.yaml`, `streams/<name>.yaml`, `tombstones.yaml`, `budgets.yaml`, `enterprise/<enterprise>.yaml`, `adapters/<adapter>/adapter.yaml`, `schedulers/<scheduler>/scheduler.yaml`, and `kernel/enterprise.generated.yaml` |

## Boundaries

- **Zero Tier-1 redeclarations:** Tier 2 never declares `k:` terms or run states.
- **Zero legacy Cell or CRD terms:** `Cell`, `CellPlacement`, project-space terms (`D3`), and runtime Kubernetes CRDs (`W8`) are forbidden. Legacy `sfa/ontologie/plattform.ttl` stays untouched and frozen.
- **Zero enterprise or installation leakage:** No `ex:` domain terms and no installation, Factory, or Stream proper names (`W7`). Factory-application concepts (agents, templates, self-healing loops) stay outside `nexus-workspaces` (`SPEC.md` §1).
- **IRI compatibility with Tier 3:** Preserves exact `fleet:` IRIs (`fleet:einstufung`, `fleet:personenbezogen`, `fleet:zeilenregel`, `fleet:feld`, `fleet:Einstufung-*`, `fleet:Zeilenregel-*`, `fleet:Lesart-*`, `fleet:DatensatzVerweisShape`) so Tier-3 `ex:` files need zero breaking renames.

## Offline Validation

Run `make ontology-deps-install` once to populate the root `.ontology-deps/` cache from hash-pinned pure-Python `rdflib 7.6.0` and `pyshacl 0.40.2` (`ontology/requirements.txt`); afterwards `make check-ontology` (wired into `make pre-ci`) runs strictly offline against `ontology/shacl-profile.ttl` (`O7`), executing `ontology/validate.py` and `ontology/tests/test_ontology.py`:

1. Strict RDF 1.1 Turtle parsing and SHACL profile/data validation over `ontology/`.
2. Disjoint-tier boundary guards (zero `k:`, `ex:`, Cell/project-space/run-state, CRD, or `W7` terms).
3. 1-to-1 schema-to-ontology parity against `schemas/{installation,stream,adapter}.schema.json` (`usageKinds` units, `lifecycle`, `access`, `pool`, `runtime`, `WS-UX-3a` `terminal` / `cockpitSplitPane` / `allowNativeAttach`, `WS-UX-4a` `desktop` / `workVolume` / `codexMode` / `storageMode` / `routingJudge`, `WS-NC-5` `pushBroker` plus `SPEC.md` §8.7 `check` invariants, and adapter `lifecycle`/`kind`).
4. Cross-tier composition checks combining pinned Tier-1 `kernel.ttl` + Tier-2 `ontology/` + synthetic Tier-3 enterprise A (`ex:`) and synthetic Tier-3 enterprise B (disjoint namespace, proving multi-enterprise reuse without touching Tier 1 or Tier 2), plus fail-closed negative tests for every boundary violation.
