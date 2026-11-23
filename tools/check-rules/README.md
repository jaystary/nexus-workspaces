# Repository Rule Checks

Deterministic offline guards enforced by `make pre-ci` (`WS0b`):

- `check_rules.py`: validates Feature IDs (`WS0a`–`WS10b`) across Rust sources and `.py`/`.sh` scripts under `tools/`, `charts/`, `harness/`, and `schemas/`, `W7` universality across chart definitions and controller crate sources, Rust workspace lint/edition/lockfile/pinning/dependency rules, `deps.txt` maintenance-gate entries and 7-day release age (including `Makefile` `DENY_VERSION`), `deny.toml` policy invariants, pinned GitHub Actions SHAs and digests, JSON Schema Draft 2020-12 meta-validation, and repository hygiene (no home paths, AWS account numbers, secrets, or tool/model attribution).
- `test_check_rules.py`: planted-violation test suite proving every guard, `Makefile` test/chart discovery, `cargo clippy`, and `cargo deny` reject their corresponding faults.

## Run

```sh
python3 tools/check-rules/check_rules.py
python3 -m unittest discover -s tools/check-rules -p 'test_*.py' -v
```
