# Controller workspace

Cargo workspace for the workspace layer's Rust controller (`SPEC.md` section 14).

## Layout

- `crates/workspace-bootstrap/`: zero-dependency bootstrap crate validating the workspace lint, formatting, test, and `cargo-deny` harness (`WS0b`).

Subsequent issues add the declaration model (`workspace-model`) and controller binary (`workspace-controller`).

## Rules

- Toolchain is pinned in `../rust-toolchain.toml` (`1.99.1`, Rust edition `2024`).
- `unsafe_code` is forbidden across the workspace.
- Outside tests, Clippy denies `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, `exit`, `dbg_macro`, `print_stdout`, `print_stderr`, and `allow_attributes_without_reason`.
- Every external dependency must be pinned with exact `=` syntax and recorded in `../deps.txt`.
- No custom resources (`W8`), no hardcoded installation/Factory/Stream names (`W7`), and no model client crates (`AGENTS.md` rule 4).
