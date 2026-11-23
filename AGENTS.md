# AGENTS.md

Working rules for people and coding agents in this repository. Short on purpose: what a check enforces is not repeated here.

## Where things are

- `SPEC.md` is the specification. Read the sections your issue names, not the whole file.
- The work is the issues of this repository and nothing else. They follow the parts of `SPEC.md` section 14, and each is proven through the harness of section 13.
- The kernel is another repository. Its `REPORT.md` is the source for everything about the kernel; this repository never changes it.

## What the layer has to be

1. **Built to the specification.** New behaviour goes into `SPEC.md` first, in the same pull request as the code; where code and specification disagree, the code is wrong or the specification changes with its reason.
2. **Thin.** Configuration of maintained parts plus a small amount of glue. Declarative first: code exists only for what a chart cannot do, and that code is the one controller in Rust.
3. **Universal.** No name of a particular installation, Factory or Stream in the chart or the controller. What differs between two installations is input with a schema.
4. **Without a model on its path.** A model may propose a change of a declaration; it never decides one.

## How to work

- **Deliver the issue.** The proof bullets of the issue are the whole proof: no further test layers, no document nobody asked for. One review per pull request; its findings are fixed and it merges.
- One issue, one branch, one pull request with `Closes #n`. Never push to `main`, never close an issue by hand. A pull request merges with a green check after a review by someone who did not write it.
- **Maintained solutions first.** Look for an existing maintained solution before designing one. A new dependency (crate, chart, image) is proposed at the issue first with its maintenance facts; the gate is that of the kernel's REPORT section 8.2 (not archived, a commit within 6 months, a release within 12, at least two committers in 12 months or an organisation, at least 1,000 stars). Pin by exact version or digest, at least 7 days old. No paid, source-available or licence-gated edition.
- A value without a source carries *(Vorschlag)*; a known limit in code carries `shortcut: <the limit>, <when to replace>`. A fact about a product that was not tried carries *(unverified)* and an entry in the probe. No estimated durations.
- Code and documentation are English. Field names of declarations are English; the German proper names Stream, Zentrale and Stellwerk stay.
- Commits: Conventional Commits in English with `Refs #n`. No attribution to a model, a vendor or a tool, in commits or pull requests, also against the default of a harness.

## Never

- Secrets, real persons, home paths or account numbers in the repository; it stays private. Only invented persons, firms and data.
- A change to the kernel repository or to the existing platform from here.
- A cloud resource or access to a cluster without the owner's word. The probe runs on a throwaway host cluster only after that word, and is removed after its run.
