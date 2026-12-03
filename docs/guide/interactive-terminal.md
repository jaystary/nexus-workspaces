# Interactive per-person terminal and hybrid desktop workbench

Each eligible Stream can expose a multi-person interactive TUI workspace at `https://<stream>.<entry.appDomain>/terminal/` and an opt-in **Hybrid Unkernel Desktop** at `https://<stream>.<entry.appDomain>/desktop/` — both fronted by the unified upfront **Connect Portal** (`https://connect.<entry.domain>/`, [`SPEC.md` §§5.8](../../SPEC.md#58-self-service-stream-connect-page-ws-ux-1), [5.9](../../SPEC.md#59-applications-opened-in-a-browser-122), [5.10](../../SPEC.md#510-per-stream-interactive-per-person-tui--warm-pool-sessions-ws-ux-3); see also [`authentication.md`](authentication.md)). Multiple people in the same Stream work concurrently inside strictly isolated per-person Kata microVM pods with zero shared PID namespace, PTY, or credentials, fast throwaway resets from a standing zero-credential warm pool (or optional per-person persistent `/work` PVCs), and optional native terminal attach via `nexus-attach`.

## Unified upfront login flow (`connect.<entry.domain>`)

1. Open `https://connect.<entry.domain>/`. Unauthenticated visitors are redirected (`302`) immediately to Keycloak's upfront sign-in screen (the `installation.connect.clientId` client, PKCE `S256`, canonical `baseUrl` `https://<connect.hostname>[:<entryPort>]/`). Both the Connect Portal sidecar and each Stream's `apps-login` proxy serve the identical dark-mode, zero-JavaScript, CSP-hardened `error.html` (`--custom-templates-dir=/etc/oauth2-proxy/templates`, `--cookie-csrf-expire=15m`, `--approval-prompt=auto`) so expired login tabs and multi-tab sign-ins recover cleanly in one click.
2. After signing in once, the zero-JavaScript **Connect Portal** (`CSP: default-src 'none'`, native `popover="auto"` identity menu that light-dismisses on outside click or `Escape`, and a zero-JS collapsible left Nexus Sidebar rail with a **Workspace Picker**) renders **only** the non-detached Streams granted by your verified `X-Forwarded-Groups` (zero cluster-wide Namespace listing, zero secrets, zero unauthorized Stream leakage):
   - **Open Desktop (`/desktop/`)** — primary launch CTA when `stream.terminal.desktop.enabled: true` and you hold a role in `stream.terminal.roles`.
   - **Open Terminal (`/terminal/`)** — lightweight dark-mode Split Cockpit / Pure TUI workspace onto the exact same per-person Kata pod and shared `/work` folder.
   - **Open `<service>` (`<path>`)** — declared Stream web applications when you hold a role in `stream.applicationRoles`.
   - **Installation Components** — optional links declared under `installation.connect.components[]`, shown strictly when you hold at least one authorized Stream group in the installation.
   - **Developer access (`<details>`)** — collapsible kubeconfig download and `kubectl` command shown only when you hold `stream.access` (`admin` or `gitops`).
3. Clicking **Open Desktop** or **Open Terminal** enters `https://<stream>.<entry.appDomain>/desktop/` or `/terminal/` through the Stream's isolated `apps-login` proxy via **Silent SSO** (reusing your existing Keycloak SSO session with zero second login prompt). Both `/desktop/` and `/terminal/` share the same collapsible left Nexus Sidebar rail (default collapsed on `/desktop/` for maximum Unkernel viewport; optionally linked back to the Connect Portal via Helm `connectUrl` / `--connect-url`). Sleeping or budget-suspended Streams degrade fail-closed to non-clickable `paused (sleeping)` / `suspended (budget)` badges.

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
  │   --cookie-expire=15m, --cookie-refresh=2m, --cookie-csrf-expire=15m,   │
  │   --approval-prompt=auto, dark zero-JS error.html templates,            │
  │   Exact / 302 redirect (non-root),                                      │
  │   --skip-auth-route for /ws/attach/<session_id>                         │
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

- [`deploy/sample-terminal/stream-terminal-sample.yaml`](../../deploy/sample-terminal/stream-terminal-sample.yaml) — standalone TUI (`usesKernel: false`), `runtime: sandboxed`, `pool: own`, `access: gitops`.
- [`deploy/sample-terminal/stream-terminal-kernel-sample.yaml`](../../deploy/sample-terminal/stream-terminal-kernel-sample.yaml) — kernel-integrated TUI (`usesKernel: true`) variant.
- [`deploy/sample-terminal/stream-desktop-sample.yaml`](../../deploy/sample-terminal/stream-desktop-sample.yaml) — kernel-integrated Hybrid Desktop (`usesKernel: true`, `stream.terminal.desktop.enabled: true`, `path: /desktop/`, `codexMode: pod`, `storageMode: ephemeral`, `routingJudge: table-only`, `workVolume: { mode: persistent-per-user, size: 10Gi }`).

Prerequisites in `installation.yaml` and host cluster:
- `installation.entry.appDomain` is set (wildcard TLS listener `*.<entry.appDomain>` on `entry.gateway`).
- `installation.runtimes.sandboxed` names the host's Kata `RuntimeClass` (for example `kata` or `kata-clh-runtime-rs`).
- `stream.isolatedConfirmationOrigin` is absent/`false` (`W5`) and `stream.pushBroker` is absent (`W26`).
- **Warm-pool `workload-quota` CPU sizing (`limits.cpu >= 4` *(Vorschlag)*):** For Streams running `terminal-broker`, active session pod(s), concurrent warm-pool replacement pods, and Kata microVM per-pod overhead (`~250m` CPU/pod *(Vorschlag)*), sizing `stream.quota` (`workload-quota`) to **`limits.cpu >= 4`** (`cpu: "4"` or higher *(Vorschlag)*) is recommended. Lower CPU ceilings (such as `2`) can starve warm-pool replenishment and cause `< 200 ms` *(Vorschlag)* Throwaway Reset to fail closed with `503` *(unverified)* while the retiring pod is still terminating.
- **Additional Hybrid Desktop prerequisites (`stream.terminal.desktop.enabled: true`):**
  - When `desktop.gateway.enabled: true`, the host cluster runs the `csi.spiffe.io` CSI driver DaemonSet and SPIRE issues `spiffe://<installation.core.trustDomain>/stream/<stream>` to synced Stream workload pods (`U23`, `A8`).
  - When `desktop.workVolume.mode: persistent-per-user`, the host cluster provides an encrypted `ReadWriteOnce` / `ReadWriteOncePod` `StorageClass` reachable by the Stream vCluster's PVC syncer (`charts/vcluster-values` keeps `fromHost.storageClasses` disabled by default, so name the host `StorageClass` explicitly via `desktop.workVolume.storageClassName` and use `reclaimPolicy: Delete` if user-initiated `Wipe /work` should release the backing volume).

Copy the sample into your declaration repository as `streams/<name>.yaml`, update `stream.name`, `delivery.repo`, and `boardItem`, and validate locally before opening the pull request:

```sh
controller/target/debug/workspace-controller check \
  --base /path/to/base-declarations \
  --head /path/to/head-declarations \
  --format text
```

Once the pull request passes the Gate and Argo CD reconciles the Stream, `charts/boundary` renders `apps-login` (with WebSocket proxying, `RequestHeaderModifier` header stripping, dark zero-JS `error.html`, `15m` CSRF expiry, `--approval-prompt=auto`, and a loop-free `Exact /` `302` `RequestRedirect` when no app/terminal/desktop mounts at `/`), host-CNI terminal policies, and `toHost` Service replication for `workbench/terminal-broker`, while `workspace-controller` reconciles the Stream's `stream-<name>-apps` OIDC client (with canonical `baseUrl`) and adds the role-gated **Open Terminal** (and **Open Desktop**) launch link to the Connect Portal.

## 2. Build and push the multi-arch image and chart

Build and push both the multi-arch `terminal-workbench` OCI image (`linux/amd64,linux/arm64`) and the `charts/terminal-workbench` Helm chart to the installation's OCI registry mirror (`installation.registry.url`):

```sh
# Preview exact commands without pushing:
deploy/sample-terminal/push-terminal-artifacts.sh \
  --registry <registry-host> \
  --dry-run

# Build multi-arch terminal image via tools/terminal-workbench/build-image.sh and push image + chart:
deploy/sample-terminal/push-terminal-artifacts.sh \
  --registry <registry-host>

# Build and push the Hybrid Desktop flavor (`Containerfile.desktop`, same-origin SHA-256 static bundle):
# 1. Build the reproducible same-origin Unkernel bundle outside the Git repository:
sh tools/terminal-workbench/desktop/build-unkernel-bundle.sh \
  --out /tmp/nexus-unkernel-bundle

# 2. Bake the verified bundle into the multi-arch desktop OCI image and push image + chart:
deploy/sample-terminal/push-terminal-artifacts.sh \
  --flavor desktop \
  --bundle-dir /tmp/nexus-unkernel-bundle \
  --registry <registry-host>

# Or build and push the air-gapped multi-stage Coding-Harness flavor (`Containerfile.harness`,
# exact-pinned Alpine 3.24 `git`, `ripgrep`, `zsh`, `tmux`, `nodejs` with zero `curl`/`npm` in the final runtime stage,
# lockfile/SRI-verified `@earendil-works/pi-coding-agent` `1.6.0` `pi` CLI + SHA-256-pinned static musl `openai/codex`
# `rust-v0.172.0` `codex` CLI loaded by default from `tools/terminal-workbench/codex-agent.env`;
# live cluster `pi`/`codex` + `OPENAI_BASE_URL` gateway inference remains *(unverified)* until run on a cluster):
deploy/sample-terminal/push-terminal-artifacts.sh \
  --flavor harness \
  --bundle-dir /tmp/nexus-unkernel-bundle \
  --registry <registry-host>

# Or build the reproducible multi-arch (`linux/amd64,linux/arm64`) Coding-Harness OCI archive locally
# (pre-bundling `pi` + pinned `codex` via `tools/terminal-workbench/codex-agent.env` and `deps.txt`):
sh tools/terminal-workbench/desktop/build-unkernel-bundle.sh \
  --out /tmp/nexus-unkernel-bundle
DESKTOP_ASSET_BUNDLE_DIR=/tmp/nexus-unkernel-bundle make harness-workbench-image
# (Equivalent explicit target: `DESKTOP_ASSET_BUNDLE_DIR=/tmp/nexus-unkernel-bundle make harness-codex-image`)
```

`build-unkernel-bundle.sh` checks out pinned `pithings/unkernel`, applies `tools/terminal-workbench/desktop/unkernel-nexus.patch`, verifies pinned kernel, Alpine EROFS, and derived UP/SMP `.wasm` SHA-256 digests, audits built assets against an explicit URL allowlist with zero inline `<script>` tags, generates `manifest.json` (`"entry": "unkernel/index.html"`) and `sha256sums.json`, and verifies every asset via `sh tools/terminal-workbench/build-image.sh --desktop --bundle-dir /tmp/nexus-unkernel-bundle --verify-bundle-only` (refusing symlinks, repo descendants/ancestors, system/home/temp roots, any git worktree, and non-empty non-bundle directories so multi-MiB `.wasm`/`.erofs` binaries are never committed and existing user paths cannot be clobbered). To test the built bundle locally before pushing, run `python3 tools/terminal-workbench/broker.py --dev-login --desktop-enabled --desktop-static-dir /tmp/nexus-unkernel-bundle`.

The helper tags each build with a commit-unique tag (`3.15.2-alpine3.24-<git-short-12-sha>`, refusing mutable `latest`), reads `containerimage.digest` atomically from BuildKit's `--metadata-file`, verifies same-origin desktop static bundle SHA-256 digests offline when `--flavor desktop` or `--flavor harness` is selected (also runnable directly via `sh tools/terminal-workbench/build-image.sh --harness --bundle-dir /tmp/nexus-unkernel-bundle --verify-bundle-only`, `DESKTOP_ASSET_BUNDLE_DIR=/tmp/nexus-unkernel-bundle make desktop-workbench-image`, `DESKTOP_ASSET_BUNDLE_DIR=/tmp/nexus-unkernel-bundle make harness-workbench-image`, or `DESKTOP_ASSET_BUNDLE_DIR=/tmp/nexus-unkernel-bundle make harness-codex-image`), refuses to overwrite an existing OCI chart version unless `--force-chart` is passed, and prints the exact immutable multi-arch image digest (`sha256:...`) and OCI chart reference. `charts/terminal-workbench` fails closed if `image.digest` is empty, all-zero, or the vanilla upstream Python base digest.

The pinned `codex` coding-agent CLI version and multi-arch tarball SHA-256 digests live permanently in [`tools/terminal-workbench/codex-agent.env`](../../tools/terminal-workbench/codex-agent.env) alongside its maintenance-gate ledger entry (`tool | openai/codex | 0.172.0`) in [`deps.txt`](../../deps.txt). `tools/terminal-workbench/build-image.sh --harness` (used by `make harness-workbench-image`, `make harness-codex-image`, and `push-terminal-artifacts.sh --flavor harness`) loads and strictly validates `tools/terminal-workbench/codex-agent.env` by default via `install_extra_agent.py` — zero shell `source`/`eval`, zero runtime package installs, and zero baked API keys. Operators can explicitly select the tracked pin with `--with-codex`, substitute another fail-closed SHA-256-verified static musl coding-agent binary with `--agent-env <path>` (or `HARNESS_AGENT_ENV_FILE=<path>` / explicit `EXTRA_AGENT_BIN`, `EXTRA_AGENT_TARBALL_URL_{AMD64,ARM64}`, `EXTRA_AGENT_TARBALL_SHA256_{AMD64,ARM64}` env vars), or opt out of the extra agent with `--no-extra-agent` (`HARNESS_NO_EXTRA_AGENT=1`). *(Note: live cluster `codex` gateway inference and pod-side auth-free provider / update-check configuration remain `(unverified)` until exercised on an owner-approved cluster.)*

## 3. Deploy `charts/terminal-workbench` inside the Stream

Target the Stream's virtual cluster (via GitOps `delivery` or, on an `admin` test Stream, `helm upgrade --install`) using [`deploy/sample-terminal/terminal-workbench-values.yaml`](../../deploy/sample-terminal/terminal-workbench-values.yaml) (TUI-only) or [`deploy/sample-terminal/desktop-workbench-values.yaml`](../../deploy/sample-terminal/desktop-workbench-values.yaml) (Hybrid Desktop + persistent per-user `/work` PVC + SPIFFE mTLS gateway bridge + host-pinned Git identity):

```sh
# Hybrid Desktop deployment (use terminal-workbench-values.yaml for TUI-only Streams):
helm upgrade --install terminal-workbench \
  oci://<registry-host>/spiegel/nexus-workspaces/charts/terminal-workbench \
  --version 0.1.0 \
  --namespace workbench --create-namespace \
  -f deploy/sample-terminal/desktop-workbench-values.yaml \
  --set registry=<registry-host> \
  --set labelPrefix=<installation.labelPrefix> \
  --set factoryName=<installation.factory> \
  --set streamName=<stream.name> \
  --set sessionPod.runtimeClassName=<installation.runtimes.sandboxed> \
  --set desktop.workVolume.storageClassName=<encrypted-rwo-delete-storage-class> \
  --set desktop.gateway.url=https://gateway.workspace.svc.cluster.local:<installation.core.gateway.port> \
  --set desktop.gateway.spiffeHelperImage=<registry-host>/spiegel/spiffe/spiffe-helper:0.12.3@sha256:58f28329f6be32ab5a80248931845157d858f0aebdf7e462217a43f019e3452f \
  --set desktop.gateway.trustDomain=<installation.core.trustDomain> \
  --set desktop.gateway.delegatedActorKeySecret=<ed25519-actor-signing-secret-name> \
  --set desktop.git.allowedHost=<declared-git-host> \
  --set image.tag=<tag-printed-in-step-2> \
  --set image.digest=sha256:<digest-printed-in-step-2>
```

Keep every `terminal.*` and `desktop.*` field (`namespace`, `service`, `port`, `path`, `roles`, `warmPoolSize`, `maxSessionsPerUser`, `maxTotalSessions`, `idleTimeoutMinutes`, `allowNativeAttach`, `cockpitSplitPane`, `desktop.enabled`, `desktop.path`, `desktop.codexMode`, `desktop.storageMode`, `desktop.routingJudge`, `desktop.workVolume`) aligned with `streams/<name>.yaml`. Optionally pass `--set connectUrl=https://connect.<entry.domain>/` to enable the **Switch Workspace** / **All Workspaces** links in the collapsible left Nexus Sidebar on `/desktop/` and `/terminal/` (omitted cleanly when unset). For `usesKernel: true` Streams, keep a non-`betrieb` `taskLabel` (the sample values set `terminal`; the chart default is empty) so both broker and session pods satisfy host admission rule `A5`.

## 4. Day-to-day usage

### Opening a workspace

1. Open the Connect Portal (`https://connect.<entry.domain>`) and click **Open Terminal** on your Stream card, or navigate directly to `https://<stream>.<entry.appDomain>/terminal/`.
2. Sign in with your Keycloak account. `apps-login` checks that you hold a group matching `installation.identity.groupScheme` and `stream.terminal.roles` (other Streams' users receive `403`).
3. Create up to `maxSessionsPerUser` simultaneous TUI sessions. When `/work` is writable inside your session pod, every `/terminal/` shell starts directly in `/work` (matching `/desktop/` `Pod shell` with zero `cd` needed; `~/workspace` symlinks to `/work`). Switch cleanly between **Split Cockpit** (side-by-side multi-pane layout over your own sessions when `cockpitSplitPane: true`) and **Pure TUI** (full-viewport single terminal preserving full scrollback without horizontal clipping), copy the full `session_id` directly from the header pill in either mode, inspect your verified subject/groups inside the top-right identity popover, and expand or collapse the left Nexus Sidebar rail to jump between `/desktop/`, `/terminal/`, **Local Terminal**, and the Connect Portal.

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

1. In the browser UI, open **Local Terminal** in the left sidebar or header (automatically calls `POST /terminal/api/sessions/<session_id>/attach-token` to mint a fresh single-use `60 s` *(Vorschlag)* HMAC attach token with a live countdown and 1-click **Copy Command** button).
2. Run the copied command in your local terminal (prefer `--token-env` so the token stays off process argv):

```sh
NEXUS_ATTACH_TOKEN='<single-use-token>' \
  nexus-attach \
  --url https://<stream>.<entry.appDomain>/terminal \
  --session <session-id> \
  --token-env NEXUS_ATTACH_TOKEN
```

Install `nexus-attach` on your `PATH` (for example by symlinking `tools/terminal-workbench/nexus-attach` into `~/.local/bin/nexus-attach`). Pass `--ca-file /path/to/ca.pem` when the installation uses a private CA. When reaching a private cluster through an HTTP `CONNECT` forward proxy (not SOCKS5 `ssh -D`) or a local SSH `-L` / `kubectl port-forward` TCP tunnel, pass either:
- `--proxy http://127.0.0.1:8888` (tunnels TLS through an HTTP `CONNECT` proxy while preserving full TLS verification), or
- `--connect-to 127.0.0.1:8443` (connects TCP to the local tunnel while preserving TLS SNI `server_hostname` and the HTTP `Host:` header from `--url`, never disabling TLS verification; mutually exclusive with `--proxy`).

`nexus-attach` sends zero browser cookies, authenticates exclusively via `X-Nexus-Attach-Token` on `/terminal/ws/attach/<session_id>`, forwards terminal window resizes (`SIGWINCH`), and detaches cleanly on `Ctrl+]` without terminating the remote session.

## 5. Hybrid Desktop runtime (`/desktop/`)

When `stream.terminal.desktop.enabled: true`, `terminal-broker` serves a 100% same-origin Unkernel desktop shell at `https://<stream>.<entry.appDomain>/desktop/` with a clean full-viewport layout (default-collapsed collapsible left Nexus Sidebar rail + single slim topbar displaying `Nexus Hybrid Desktop`, the Stream pill, a green `Connected` status button opening a collapsible **Connection & Diagnostics** popover with `session`, `wisp`, `epoch`, handover/reconnect/log/inspector actions, and an `Open Terminal` CTA), strict cross-origin isolation (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, `Cross-Origin-Resource-Policy: same-origin`), strict Desktop CSP (`script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'`; top-level `/desktop/` stays `frame-ancestors 'none'` + `X-Frame-Options: DENY`, while `/desktop/static/*` uses `frame-ancestors 'self'`, `style-src 'self'; style-src-attr 'unsafe-inline'`, `X-Frame-Options: SAMEORIGIN`, and RFC 9110 byte-`Range` streaming for `.wasm`/`.erofs` assets), zero external CDN fetches, and a broker-locked Wisp v1 multiplexer accepting **only** `pod:7682` (`nexus-exec` remote execution, zero `sshd`/`sudo`/SSH keys) and `pod:5640` (non-root `9p2000.L` `/work` export) routed strictly to the caller's own isolated Kata pod (all raw IPs, IMDS, cluster DNS, external hosts, and UDP targets fail closed with `WISP_CLOSE_BLOCKED 0x47`). When `/desktop/static/manifest.json` declares a built Unkernel entry (`"entry": "unkernel/index.html"`), `desktop.js` mounts the Linux-in-WebAssembly desktop inside `#vm-canvas`, bridges both the kernel's `net-wisp` stack (`9p2000.L` `pod:5640`) and the Unkernel host command `nexus-exec` (`pod:7682`) over dual `MessagePort`s through `WispHandoverClient` (`13m` `HANDOVER`), and pins hardened **Pod shell** (`mount-work.sh` + injection-safe `$HOME/.nexus-route-bin` PATH-shim auto-router for heavy dev & pod `/usr/local/bin` coding-harness tools so bare commands like `pi`, `codex`, `git`, `rg`, `python3`, `node`, `make`, `cargo` run automatically on the Kata pod in `/work` without bloating Alpine `.erofs`, while `tab <cmd>`, `pod <cmd>`, and `r <cmd>` keep explicit overrides) and **Pod agent** apps in the desktop dock.

### `/work` `9p2000.L` storage (`ephemeral` vs `persistent-per-user`, zero bytes on laptop SSD)

- **Browser storage (`desktop.storageMode`):**
  - `ephemeral` (default, **mandatory fail-closed** whenever `stream.dataClass` exceeds `installation.hostedModelClearance`): Unkernel boots strictly in RAM (`Clear-Site-Data: "storage", "cache"`, `Cache-Control: no-store`, `X-Nexus-Desktop-Ram-Only: true`, `opfs: false`, `indexedDb: false`). Zero user files or transcripts persist on the laptop SSD; all workspace files live inside the Kata pod over `9p2000.L` `/work`.
  - `browser-cache` (opt-in on `public`/`normal` Streams at or below `hostedModelClearance`): enables OPFS caching of base runtime state while keeping `/work` exclusively on the Kubernetes pod.
- **Pod `/work` volume (`desktop.workVolume.mode`):**
  - `ephemeral` (default): claims clean throwaway pods from the standing warm pool (`< 200 ms` *(Vorschlag)* on warm hit).
  - `persistent-per-user` (`size: 1Gi..100Gi`): provisions a per-person `ReadWriteOnce` / `ReadWriteOncePod` PVC (`work-<owner-sub-hash>`) strictly inside `terminal.namespace` via narrow namespace-scoped PVC RBAC (`warmPoolSize: 0`, `maxSessionsPerUser: 1`; supply a host-provisioned encrypted `StorageClass` with `reclaimPolicy: Delete` so user-initiated wipes release the backing volume). **Reset VM** recycles the Kata pod while preserving `work-<owner-sub-hash>`; **Wipe `/work`** (`POST /desktop/api/work-volume/wipe`) requires the explicit confirmation phrase `WIPE work-<owner-sub-hash>` and tears down the caller's sessions before deleting the PVC. Cross-user access returns uniform `404`.
- **Surviving the 15-minute WebSocket lifetime cap:** At `T = 13m` (`780 s` of the `900 s` cap matching `apps-login` `--cookie-expire=15m`), `desktop.js` performs same-origin `GET /desktop/api/auth/ping` through `apps-login`. When `apps-login` returns `200 OK`, it opens a second authenticated WebSocket (`/desktop/ws/wisp/<session_id>?epoch=N+1&handover=<prev_conn_id>`) and runs a bidirectional-fenced dual-socket `HANDOVER` (`handover_client_fence` -> `handover_server_fence` -> `handover_ack`), atomically migrating all open `nexus-exec` and `9p2000.L` streams with zero dropped bytes before retiring the old socket. Revoked sessions fail the ping and still hard-close at `15m`. `apps-login` configures `--cookie-refresh=2m` alongside `--cookie-expire=15m` (`#217`, `D-05`) so revoked browser sessions and removed group memberships are revalidated against Keycloak within `<= 2m` worst-case fallback while active sessions slide cleanly across the 13-minute handover cycle *(live multi-cycle renewal and `invalid_grant` cookie clearing against Keycloak `26.8.2` remain `(unverified)` on a live cluster; `stream-<name>-apps` must keep refresh-token rotation disabled)*.

### Coding-agent execution (`codexMode`: `pod` default vs `tab` opt-in)

- **`pod` (default):** The coding-agent CLI runs inside your isolated Kata pod (`tmux`/`session_agent`), survives browser tab closure and laptop sleep, requires zero browser OPFS download, and sends `/v1/hosted/responses` requests through the pod's loopback `SpiffeGatewayForwarder` (`127.0.0.1:18080`) over TLS 1.3 SPIFFE X.509-SVID mTLS to `core.gateway` with zero model-provider API keys in pod or browser.
- **`tab` (opt-in):** Runs the coding-agent CLI inside the browser tab while delegating command execution and subagents to the Kata pod via `nexus-exec` (`pod:7682`) and authenticating to the gateway bridge via short-lived (`<= 300 s`, `human: false`) broker session tokens (`POST /desktop/api/sessions/<id>/gateway-token`), which are validated and stripped before SPIFFE mTLS egress.

### Command routing (`table-only` default vs optional `gateway-systemone`)

- **`table-only` (default, air-gapped ready):** Known light utilities execute in the browser tab, known heavy and all unknown commands route fail-safe to the Kata pod, and any local command exceeding `2 s` CPU auto-demotes to the pod in `/work/.tabsplit/verdicts`.
- **`gateway-systemone` (opt-in, requires `installation.core`):** Queries `core.gateway` `/v1/hosted/systemone` over SPIFFE mTLS with zero external API keys, applies the `0.7` / `0.3` routing threshold table, and degrades fail-safe to `"pod"` (never caching failed lookups) whenever SystemOne is absent (`404`/`502`/`503`), unreachable, or times out.

### Downstream Git identity and `X-Nexus-Delegated-Actor` (`human: false`)

- **Git author/committer identity:** `terminal-broker` derives sanitized `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME`, and `GIT_COMMITTER_EMAIL` strictly from verified `apps-login` headers (`X-Forwarded-Preferred-Username`, `X-Forwarded-Email`), stripping control characters and refusing client overrides (`400`).
- **Host-pinned memory-only `git-credential-nexus`:** Installed inside the session pod for the single declared HTTPS Git/Forgejo host (`desktop.git.allowedHost`). Requires an active verified browser session and an explicit human-confirmed short-lived push grant (`<= 300 s`, repository-bounded, refusing `human: true` JWTs, foreign hosts, and raw IPs). Its `store` command is an unconditional no-op writing zero PATs or SSH keys to `/work` or `~/.git-credentials`. *(Live Forgejo OIDC HTTP bearer push acceptance remains `(unverified)` until exercised on an owner-approved cluster.)*
- **Signed `X-Nexus-Delegated-Actor` (`human: false`):** `SpiffeGatewayForwarder` strips all client-supplied `Authorization`/`X-Api-Key`/spoofed identity headers and attaches a short-lived (`<= 300 s`) broker-signed `X-Nexus-Delegated-Actor` assertion carrying `{iss: "terminal-broker", stream, sub_hash: <12-hex-owner-sub-hash>, session_id, act: {sub: "spiffe://<trustDomain>/stream/<stream>"}, human: false}` — giving downstream audit logs pseudonymous per-session attribution with zero person PII (`D26`) while structurally preventing autonomous agent loops from passing a `human: true` Governance Hold check (`D19`/`W5`).

### Browser support, Microsoft Edge policy guidance, and automatic `/terminal/` fallback

- **Supported browsers:** Chromium / **Microsoft Edge 137+** *(unverified)* (requires WebAssembly JSPI `WebAssembly.Suspending` and Cross-Origin Isolation `self.crossOriginIsolated` for `SharedArrayBuffer`).
- **Automatic graceful fallback:** On `/desktop/` load, `desktop.js` checks `typeof WebAssembly?.Suspending === "function" && self.crossOriginIsolated`. On older browsers, Firefox/Safari, mobile devices, or corporate Edge profiles blocking WebAssembly JSPI, the page surfaces a fallback banner with a 1-click **Open Terminal (`/terminal/`)** link onto the exact same per-person Kata pod with zero WebAssembly required.
- **Corporate Microsoft Edge policy guidance *(unverified)*:** Where enterprise Enhanced Security Mode or Sleeping Tabs is enabled, verify the exact policy names and Chromium URL-filter syntax against your enterprise Edge ADMX/documentation before rollout:
  - `EnhanceSecurityModeBypassListDomains` *(unverified)*: exempt `*.<entry.appDomain>` so WebAssembly JSPI remains enabled for authorized Streams.
  - `SleepingTabsBlockedForUrls` *(unverified)*: exempt `[*.]<entry.appDomain>` (Chromium URL-pattern syntax) so long-lived desktop tabs are not suspended mid-handover.

## 6. Real-cluster multi-user acceptance probes

On an owner-approved cluster (`AGENTS.md`), verify the live terminal or Hybrid Desktop path end-to-end with [`harness/probes/terminal/`](../../harness/probes/terminal):

### Terminal-only 6-check probe (`WS-UX-3c`)

1. Copy [`harness/probes/terminal/probe.example.yaml`](../../harness/probes/terminal/probe.example.yaml) to a local file (outside Git), set `terminalUrl`, two distinct test users in `stream.terminal.roles`, and `terminalNamespace` for read-only Pod label/RuntimeClass verification (or explicitly set `allowHttpOnly: true` for HTTP/WSS-only checks), plus optional `kubeconfig`. Never put passwords or cookies in YAML.
2. Validate the config offline:

```sh
python3 -m harness.probes.terminal validate-config --config /tmp/terminal-probe.yaml
```

3. Run all six live terminal checks (unauthenticated OIDC redirect + `X-Forwarded-Uri` spoof defense, multi-user concurrent TUIs + tmpfs/Pod isolation + cross-user `404`, disconnect/reattach persistence, Throwaway Reset + warm-pool replenishment, `nexus-attach` co-attach + resize + replay refusal, and CSWSH `Origin` `403` defense):

```sh
export TERMINAL_PROBE_USER_A_PASSWORD='...'
export TERMINAL_PROBE_USER_B_PASSWORD='...'
make probe-terminal TERMINAL_PROBE_CONFIG=/tmp/terminal-probe.yaml
```

### Full Hybrid Desktop 6-check probe (`WS-UX-4e`)

1. Copy [`harness/probes/terminal/probe.desktop.example.yaml`](../../harness/probes/terminal/probe.desktop.example.yaml) to a local file (outside Git), set `connectUrl`, `terminalUrl`, `desktopUrl`, `streamName`, optional `unauthorizedStreamName`, `expectedRouteTier` (`hosted` or `self-hosted` for elevated Streams), `responsesModel`, `expectedSystemOneState` (`absent` or `available`), `expectedGitHost`, `spiffeTrustDomain`, `terminalNamespace`, and two distinct test users. Prefer `delegatedActorPublicKeyFile` (EdDSA Ed25519 public PEM) over symmetric `delegatedActorHmacEnv`, leave `gatewayLoopbackUrl`/`gitCredentialEndpoint` empty on live clusters for `codexMode: pod` so Check 6 runs inside the live session pod over Wisp `nexus-exec` (`codexMode: tab` requires either an explicit `gatewayLoopbackUrl` or `allowSkipInPodChecks: true`), and keep `wipeTestPvcsOnCleanup: false` unless using dedicated disposable probe accounts.
2. Validate the config offline:

```sh
python3 -m harness.probes.terminal validate-config --desktop --config /tmp/desktop-probe.yaml
```

3. Run all six live Hybrid Desktop checks (upfront `connect.<domain>` login + authorized Stream card with **Open Desktop** / **Open Terminal** targeting the Stream origin and zero JS/secrets/leakage, Silent SSO into `/desktop/` with `COOP`/`COEP`/`CORP` + Desktop CSP + RAM-only headers + zero external URLs, capability check + `/terminal/` fallback, locked Wisp mux `nexus-exec` + non-root `9p2000.L` `/work` + `CLOSE 0x47` allowlist refusal + immediate `/desktop/api/auth/ping` & bidirectional fenced JSON + binary `0x05` `HANDOVER` with active in-flight traffic + stale replay `404`, multi-user uniform `404` isolation across sessions/handover/PVC wipe, and in-pod `GIT_*` identity / `git-credential-nexus` / signed `X-Nexus-Delegated-Actor` / zero-key Responses API + SystemOne verification):

```sh
export TERMINAL_PROBE_USER_A_PASSWORD='...'
export TERMINAL_PROBE_USER_B_PASSWORD='...'
make probe-desktop DESKTOP_PROBE_CONFIG=/tmp/desktop-probe.yaml
```

Both probes automatically delete every session they created in their `finally` blocks and print a structured JSON report containing zero passwords, cookies, grant secrets, or attach tokens. Offline full-stack verification of both probes runs automatically in `make pre-ci` (`harness/tests/test_sample_terminal_e2e.py` and `harness/tests/test_desktop_sample_e2e.py`); live real-cluster execution of `make probe-terminal` and `make probe-desktop` remains *(unverified)* until executed on an owner-approved cluster.
