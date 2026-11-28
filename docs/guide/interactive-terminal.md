# Interactive per-person terminal workbench

Each eligible Stream can expose a multi-person interactive TUI workspace at `https://<stream>.<entry.appDomain>/terminal/` (or from the **Open Terminal** launch link on the Connect Portal, `SPEC.md` §§5.8, 5.10). Multiple people in the same Stream work concurrently inside strictly isolated per-person Kata microVM pods with zero shared filesystem, PID namespace, or PTY, fast throwaway resets from a standing zero-credential warm pool, and optional native terminal attach via `nexus-attach`.

## How traffic and isolation work

```
  Browser (Split Cockpit / Pure TUI)         Native terminal (nexus-attach)
            │                                              │
            │ __Host-ws_app cookie + Origin                │ X-Nexus-Attach-Token (60 s single-use, zero cookies)
            ▼                                              ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ entry.gateway (TLS + RequestHeaderModifier: strip X-Forwarded-Uri /     │
  │                X-Original-URL on every HTTPRoute rule)                  │
  └──────────────────────────────────┬──────────────────────────────────────┘
                                     ▼
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ stream-<name>/Deployment/apps-login (oauth2-proxy v7.15.6 -> Keycloak)  │
  │   --skip-auth-strip-headers=true, --proxy-websockets=true,              │
  │   --cookie-expire=15m, --skip-auth-route for /ws/attach/<session_id>    │
  └──────────────────────────────────┬──────────────────────────────────────┘
                                     ▼ (vCluster toHost Service app-terminal-broker)
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ Stream vCluster namespace: workbench (`terminal.namespace`)             │
  │   Deployment/terminal-broker (replicas: 1, port 7681)                   │
  │     - CSWSH Origin check + exact groupScheme role check                 │
  │     - <= 15m WebSocket lifetime matching apps-login cookie              │
  │     - manages warm-pool Pods + per-pod 0440 Secrets                     │
  │        ├── Pod term-warm-a (Kata, owner-sub-hash=userA, port 7682)      │
  │        ├── Pod term-warm-b (Kata, owner-sub-hash=userA, port 7682)      │
  │        └── Pod term-warm-c (Kata, owner-sub-hash=userB, port 7682)      │
  └─────────────────────────────────────────────────────────────────────────┘
```

Host-CNI policies rendered by `charts/boundary` exclude `terminal.namespace` from `allow-workload-intra-stream` and `allow-workload-to-control-plane` (`vcluster.loft.sh/namespace NotIn [<terminal.namespace>]`), so session pods hold zero Kubernetes API access (`automountServiceAccountToken: false`) and zero cross-session lateral ingress.

> **Trust boundary (`access: gitops` vs `access: admin`).** Use `access: gitops` whenever co-tenant isolation must hold against Stream administrators: under `access: admin`, Stream admins hold `*/*/*` (`pods/exec`, `secrets/get`) inside the virtual cluster (`SPEC.md` §5.10).

## 1. Enable `stream.terminal` on a Stream

Ready-to-copy sample Stream declarations live in [`deploy/sample-terminal/`](../../deploy/sample-terminal):

- [`deploy/sample-terminal/stream-terminal-sample.yaml`](../../deploy/sample-terminal/stream-terminal-sample.yaml) — standalone (`usesKernel: false`), `runtime: sandboxed`, `pool: own`, `access: gitops`.
- [`deploy/sample-terminal/stream-terminal-kernel-sample.yaml`](../../deploy/sample-terminal/stream-terminal-kernel-sample.yaml) — kernel-integrated (`usesKernel: true`) variant.

Prerequisites in `installation.yaml`:
- `installation.entry.appDomain` is set (wildcard TLS listener `*.<entry.appDomain>` on `entry.gateway`).
- `installation.runtimes.sandboxed` names the host's Kata `RuntimeClass` (for example `kata` or `kata-clh-runtime-rs`).
- `stream.isolatedConfirmationOrigin` is absent/`false` (`W5`) and `stream.pushBroker` is absent (`W26`).

Copy the sample into your declaration repository as `streams/<name>.yaml`, update `stream.name`, `delivery.repo`, and `boardItem`, and validate locally before opening the pull request:

```sh
controller/target/debug/workspace-controller check \
  --base /path/to/base-declarations \
  --head /path/to/head-declarations \
  --format text
```

Once the pull request passes the Gate and Argo CD reconciles the Stream, `charts/boundary` renders `apps-login` (with WebSocket proxying and `RequestHeaderModifier` header stripping), host-CNI terminal policies, and `toHost` Service replication for `workbench/terminal-broker`, while `workspace-controller` reconciles the Stream's `stream-<name>-apps` OIDC client and adds the role-gated **Open Terminal** launch link to the Connect Portal.

## 2. Build and push the multi-arch image and chart

Build and push both the multi-arch `terminal-workbench` OCI image (`linux/amd64,linux/arm64`) and the `charts/terminal-workbench` Helm chart to the installation's OCI registry mirror (`installation.registry.url`):

```sh
# Preview exact commands without pushing:
deploy/sample-terminal/push-terminal-artifacts.sh \
  --registry <registry-host> \
  --dry-run

# Build multi-arch image via tools/terminal-workbench/build-image.sh and push image + chart:
deploy/sample-terminal/push-terminal-artifacts.sh \
  --registry <registry-host>
```

The helper tags each build with a commit-unique tag (`3.14.10-alpine3.24-<git-short-12-sha>`, refusing mutable `latest`), reads `containerimage.digest` atomically from BuildKit's `--metadata-file`, refuses to overwrite an existing OCI chart version unless `--force-chart` is passed, and prints the exact immutable multi-arch image digest (`sha256:...`) and OCI chart reference. `charts/terminal-workbench` fails closed if `image.digest` is empty, all-zero, or the vanilla upstream Python base digest.

## 3. Deploy `charts/terminal-workbench` inside the Stream

Target the Stream's virtual cluster (via GitOps `delivery` or, on an `admin` test Stream, `helm upgrade --install`) using [`deploy/sample-terminal/terminal-workbench-values.yaml`](../../deploy/sample-terminal/terminal-workbench-values.yaml):

```sh
helm upgrade --install terminal-workbench \
  oci://<registry-host>/spiegel/nexus-workspaces/charts/terminal-workbench \
  --version 0.1.0 \
  --namespace workbench --create-namespace \
  -f deploy/sample-terminal/terminal-workbench-values.yaml \
  --set registry=<registry-host> \
  --set labelPrefix=<installation.labelPrefix> \
  --set factoryName=<installation.factory> \
  --set streamName=<stream.name> \
  --set sessionPod.runtimeClassName=<installation.runtimes.sandboxed> \
  --set image.tag=<tag-printed-in-step-2> \
  --set image.digest=sha256:<digest-printed-in-step-2>
```

Keep every `terminal.*` field (`namespace`, `service`, `port`, `path`, `roles`, `warmPoolSize`, `maxSessionsPerUser`, `maxTotalSessions`, `idleTimeoutMinutes`, `allowNativeAttach`, `cockpitSplitPane`) aligned with `streams/<name>.yaml`. For `usesKernel: true` Streams, keep a non-`betrieb` `taskLabel` (default `terminal`) so both broker and session pods satisfy host admission rule `A5`.

## 4. Day-to-day usage

### Opening a workspace

1. Open the Connect Portal (`https://connect.<entry.domain>`) and click **Open Terminal** on your Stream card, or navigate directly to `https://<stream>.<entry.appDomain>/terminal/`.
2. Sign in with your Keycloak account. `apps-login` checks that you hold a group matching `installation.identity.groupScheme` and `stream.terminal.roles` (other Streams' users receive `403`).
3. Create up to `maxSessionsPerUser` simultaneous TUI sessions. Switch between **Split Cockpit** (side-by-side multi-pane layout over your own sessions when `cockpitSplitPane: true`) and **Pure TUI** (full-viewport single terminal).

### Running coding and agent CLIs without keys in the pod

Session pods run under `restricted` Pod Security with read-only rootfs, memory-backed ephemeral scratch (`emptyDir: {medium: Memory}`), and zero stored model-provider API keys. In installations where `installation.core` is configured, model requests from coding or agent CLIs inside the Stream go through the Stream's replicated `core.gateway` Service (`workspace/gateway`), where the installation base attaches provider credentials and enforces `dataClass` clearance (`W10`), daily token caps (`W11`), and monthly epic budgets (`D27`). (Standalone installations without `installation.core` omit `workspace/gateway`.)

### Persistence across browser disconnects

Closing your browser tab or laptop detaches only the browser WebSocket. Your pod's PTY/tmux session stays alive until `idleTimeoutMinutes` elapses, the hard pod lifetime ceiling (`sessionPod.activeDeadlineSeconds`, default `28800 s` / 8 h — standing idle warm pods are proactively recycled at half-life before reaching that cliff) expires, or the Stream sleeps/suspends. Reopening `/terminal/` reattaches to the exact same running processes. Note that each browser WebSocket is capped at `15m` (`900 s`, matching `apps-login` `--cookie-expire=15m`), after which the UI triggers clean re-authentication without killing your pod.

### Throwaway Reset

Click **Reset** (or `POST /terminal/api/sessions/<session_id>/reset`) to discard a tainted sandbox:
- The broker atomically claims a clean standing warm-pool pod (`< 200 ms` *(Vorschlag)* on warm hit),
- Destroys the old pod and its per-pod `0440` Secret (wiping all ephemeral scratch state),
- Reattaches your live WebSocket seamlessly with a `session_reset` banner, and
- Replenishes the standing warm pool in the background.

### Native terminal attach (`nexus-attach`)

When `allowNativeAttach: true`, you can co-attach your local terminal emulator (Ghostty, iTerm, Alacritty, Terminal.app) to any of your own live sessions alongside or instead of the browser:

1. In the browser UI, click **Attach CLI** (calls `POST /terminal/api/sessions/<session_id>/attach-token`) to mint a single-use `60 s` *(Vorschlag)* HMAC attach token.
2. Run the printed command in your local terminal (prefer `--token-env` so the token stays off process argv):

```sh
NEXUS_ATTACH_TOKEN='<single-use-token>' \
  ./tools/terminal-workbench/nexus-attach \
  --url https://<stream>.<entry.appDomain>/terminal \
  --session <session-id> \
  --token-env NEXUS_ATTACH_TOKEN
```

Pass `--ca-file /path/to/ca.pem` when the installation uses a private CA. `nexus-attach` sends zero browser cookies, authenticates exclusively via `X-Nexus-Attach-Token` on `/terminal/ws/attach/<session_id>`, forwards terminal window resizes (`SIGWINCH`), and detaches cleanly on `Ctrl+]` without terminating the remote session.

## 5. Real-cluster multi-user acceptance probe

On an owner-approved cluster (`AGENTS.md`), verify the complete live path end-to-end with [`harness/probes/terminal/`](../../harness/probes/terminal):

1. Copy [`harness/probes/terminal/probe.example.yaml`](../../harness/probes/terminal/probe.example.yaml) to a local file (outside Git), set `terminalUrl`, two distinct test users in `stream.terminal.roles`, and `terminalNamespace` for read-only Pod label/RuntimeClass verification (or explicitly set `allowHttpOnly: true` for HTTP/WSS-only checks), plus optional `kubeconfig`. Never put passwords or cookies in YAML.
2. Validate the config offline:

```sh
python3 -m harness.probes.terminal validate-config --config /tmp/terminal-probe.yaml
```

3. Run all six live checks (unauthenticated OIDC redirect + `X-Forwarded-Uri` spoof defense, multi-user concurrent TUIs + tmpfs/Pod isolation + cross-user `404`, disconnect/reattach persistence, Throwaway Reset + warm-pool replenishment, `nexus-attach` co-attach + resize + replay refusal, and CSWSH `Origin` `403` defense):

```sh
export TERMINAL_PROBE_USER_A_PASSWORD='...'
export TERMINAL_PROBE_USER_B_PASSWORD='...'
make probe-terminal TERMINAL_PROBE_CONFIG=/tmp/terminal-probe.yaml
```

The probe automatically deletes every session it created in its `finally` block and prints a structured JSON report containing zero passwords, cookies, or attach tokens. Offline verification of the same probe against real `broker.py`, `KubernetesWarmPoolBackend`, `session_agent.py`, and `nexus-attach` runs automatically in `make pre-ci` (`harness/tests/test_sample_terminal_e2e.py`).
