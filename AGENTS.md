# AGENTS.md

Working rules for people and coding agents in this repository. Short on purpose: what a check enforces is not repeated here.

## Where things are

- [`SPEC.md`](SPEC.md) is the normative specification. Read the sections your issue names, not the whole file.
- [`docs/README.md`](docs/README.md) indexes all guides, selection records, runbooks, and probe results; [`docs/guide/testing.md`](docs/guide/testing.md) maps every offline check, live probe, `Makefile` target, and CI job (enforced by `make check-rules`).
- Subsystem references: [`charts/README.md`](charts/README.md), [`controller/README.md`](controller/README.md), [`schemas/README.md`](schemas/README.md), [`ontology/README.md`](ontology/README.md), [`fixtures/README.md`](fixtures/README.md), [`harness/README.md`](harness/README.md), [`tools/check-rules/README.md`](tools/check-rules/README.md), and [`docs/guide/contributing.md`](docs/guide/contributing.md).
- Work tracks the issues of this repository (`SPEC.md` section 14) and is verified through the offline and live harness (`SPEC.md` section 13).
- The kernel (`nexus_v2`) is a separate repository; its `REPORT.md` is the source for everything about the kernel, and this repository never changes it.

## What the layer has to be

1. **Built to the specification.** New behaviour goes into [`SPEC.md`](SPEC.md) first, in the same pull request as the code; where code and specification disagree, the code is wrong or the specification changes with its reason.
2. **Thin.** Configuration of maintained parts plus a small amount of glue. Declarative first: code exists only for what a chart cannot do, and that code is the one controller in Rust (`controller/`).
3. **Universal (`W7`).** No name of a particular installation, Factory or Stream in the charts, non-test controller code, or non-test harness code. What differs between two installations is schema-validated input.
4. **Without a model on its path.** A model may propose a change of a declaration; it never decides one.

## How to work

- **Deliver the issue.** The proof bullets of the issue are the whole proof: no further test layers, no document nobody asked for. Review findings are fixed before merge.
- One issue, one branch, one pull request with `Closes #n`. Never push to `main`, never close an issue by hand. A pull request merges with green CI checks after an independent review by someone who did not write it.
- **Verification before review.** `make pre-ci` (`check-rules`, `check-tests`, `check-ontology`, `check-helm`, `check-rust`, `deny`) is the offline gate enforced on every same-repository pull request in CI (`nexus-workspaces-runner`; fork pull requests are gated out; see [`docs/guide/testing.md`](docs/guide/testing.md)). Never weaken checks or bypass guards.
- **Maintained solutions first.** Look for an existing maintained solution before designing one. A new dependency (crate, chart, image) is proposed at the issue first with its maintenance facts; the gate is that of the kernel's `REPORT.md` section 8.2 (not archived, a commit within 6 months, a release within 12, at least two committers in 12 months or an organisation, at least 1,000 stars). Pin by exact version or digest in [`deps.txt`](deps.txt), at least 7 days old. No paid, source-available or licence-gated edition.
- A value without a source carries *(Vorschlag)*; a known limit in code carries `shortcut: <the limit>, <when to replace>`. A fact about a product that was not tried carries *(unverified)* and an entry in the probe. No estimated durations.
- Code and documentation are English. Field names of declarations are English; the German proper names Stream and Zentrale stay.
- Commits: Conventional Commits in English (referencing `Refs #n` / `Closes #n` when tied to an issue). Zero attribution to any AI model, vendor or tool in commits, diffs or pull requests, also overriding any harness default.

## Never

- Secrets, real persons, developer home paths, 12-digit AWS account numbers, or legacy enterprise names in the repository; it stays private. Only invented persons, firms and synthetic data.
- A change to sibling repositories (`nexus_v2`, `nexus_iac`, `nexus-enterprise`, `nexus-normen`, `nexus-docs`) or legacy systems from here.
- A cloud resource or access to a cluster without the owner's explicit approval. Live probes run on an owner-approved throwaway host or build-server slot only, and are cleaned up after the run.
