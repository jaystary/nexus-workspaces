# Fixtures

Disjoint invented declaration fixture sets (`nordwerk/` and `suedlicht/`) and negative counter-examples (`invalid/`) used to prove schema validation (`WS1b`), universality (`W7`, `WS1c`), Zentrale service replacement (`W18`), and `check` rules (`WS4b`).

- `nordwerk/`: first invented installation, Factory, Stream, tombstone, and Zentrale contract set (`WS1b`), plus `nordwerk/zentrale-swap/` demonstrating `W18` replacement of all four Zentrale services without modifying `streams/*.yaml`, `tombstones.yaml`, or declaration schemas, and `names.txt` listing its fixture names for `W7` universality enforcement.
- `suedlicht/`: second completely disjoint invented vocabulary proving `W7` universality (`WS1b`, `WS1c`), with `names.txt` listing its fixture names for `W7` universality enforcement.
- `standalone/`: standalone (no-kernel) invented installation omitting `installation.core` with all Streams setting `usesKernel: false`.
- `standalone-invalid/`: negative multi-file fixture omitting `installation.core` while a Stream sets `usesKernel: true` (must fail closed in `workspace-controller check` and charts).
- `invalid/`: single-defect counter-example fixtures covering declaration and contract schema rejections (`W1`, `W2`, `W3`, `W21`).

Only invented names and synthetic data may appear here (`AGENTS.md`).
