# nexus-workspaces

The workspace layer: each Stream gets its own Kubernetes API, one open-source virtual cluster in one namespace of a shared host cluster, inside a boundary on the host that the Stream cannot change.

- One installation is one host cluster with its core (kernel, gateway, trust root, operations) and its Zentrale services (identity, Git, delivery, registry).
- A Factory is a grouping of Streams, not a runtime object.
- The inputs are declaration files in Git with a schema; one chart renders them through delivery; one small controller in Rust does what a chart cannot.
- A Stream installs whatever applications it wants; an application may use the kernel and need not.

Status: specification only. Nothing is built.

- [`SPEC.md`](SPEC.md): the specification, with the open decisions for the owner in section 3.2 and the parts to build in section 13.
- [`AGENTS.md`](AGENTS.md): how to work here.

The repository is private.
