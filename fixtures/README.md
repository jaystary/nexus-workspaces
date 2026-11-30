# Fixtures

Disjoint invented declaration fixture sets (`nordwerk/` and `suedlicht/`) and negative counter-examples (`invalid/`) used to prove schema validation (`WS1b`), universality (`W7`, `WS1c`), Zentrale service replacement (`W18`), and `check` rules (`WS4b`).

- `nordwerk/`: first invented installation, Factory, Stream, tombstone, and Zentrale contract set (`WS1b`), plus `nordwerk/zentrale-swap/` demonstrating `W18` replacement of all four Zentrale services without modifying `streams/*.yaml`, `tombstones.yaml`, or declaration schemas, and `names.txt` listing its fixture names for `W7` universality enforcement.
- `suedlicht/`: second completely disjoint invented vocabulary proving `W7` universality (`WS1b`, `WS1c`), with `names.txt` listing its fixture names for `W7` universality enforcement.
- `standalone/`: standalone (no-kernel) invented installation omitting `installation.core` with all Streams setting `usesKernel: false`.
- `standalone-invalid/`: negative multi-file fixture omitting `installation.core` while a Stream sets `usesKernel: true` (must fail closed in `workspace-controller check` and charts).
- `private-ca/`: valid installation fixture exercising `installation.identity.certificateAuthority` private-CA pinning.
- `nc5-synthesis/`: valid fixture exercising `stream.pushBroker` zero-egress sandboxed push-broker profile (`WS-NC-5`).
- `kernel-contract/`: pinned `nexus_v2` handover checksums (`kernel-pin.json`), vendored Tier-1 `kernel.ttl`, and RFC 8785 canonicalization vectors for offline/live kernel-contract checks.
- `invalid/`: single-defect counter-example fixtures covering declaration and contract schema rejections (`W1`, `W2`, `W3`, `W21`).
- `snapshot-image-invalid/`: negative multi-file fixture verifying refusal of an `access: admin` Stream on a ring lacking `images.snapshot` (`W39`).

Only invented names and synthetic data may appear here (`AGENTS.md`).
