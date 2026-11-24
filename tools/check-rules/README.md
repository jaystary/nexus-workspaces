# Repository Rule Checks

Deterministic offline guards enforced by `make pre-ci` (`WS0b`):

- `check_rules.py`: validates Feature IDs read dynamically from `SPEC.md`'s feature table across Rust crate sources, crate integration tests (`crates/*/tests/`), `build.rs`, chart files (`charts/**/*.{yaml,yml,tpl}`), and `.py`/`.sh` scripts under `tools/`, `charts/`, `harness/`, and `schemas/`; `W7` universality built dynamically from `fixtures/*/names.txt` (verified complete against fixture declarations) across chart definitions, non-test controller crate sources (keeping Rust fixture names under `crates/*/tests/`), and all non-test files under `harness/` (including `harness/probes/`); Rust workspace lint/edition/lockfile/pinning/dependency rules; Helm `Chart.yaml` dependency pins; `deps.txt` maintenance-gate entries and 7-day release age (including `Makefile` `DENY_VERSION`/`HELM_VERSION` and all workflow pinned `apt` packages including `host-pkg` build-host utilities); `deny.toml` policy invariants (single source of truth for banned model crates); pinned GitHub Actions SHAs/digests, reusable workflows, basename-matched `apt` installs, shell-wrapped/unvetted installers (`pip`, `snap`, `cargo install`), and pipe-to-shell downloads; JSON Schema Draft 2020-12 meta-validation; and repository hygiene (no developer home paths, ARN/ECR or digit-bounded 12-digit / 4-4-4 AWS account numbers excluding >=32-hex digests and UUIDs, secrets, or tool/model attribution).
- `test_check_rules.py`: planted-violation test suite proving every guard, `Makefile` test/chart discovery, `cargo clippy` (`unwrap_used` and `unsafe_code`), and `cargo deny` (licences, sources, bans) reject their corresponding faults.

## Run

```sh
python3 tools/check-rules/check_rules.py
python3 -m unittest discover -s tools/check-rules -p 'test_*.py' -v
```
