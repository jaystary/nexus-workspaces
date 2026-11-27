#!/usr/bin/env bash
# Feature: WS8a
# Live U24 proof (#92): verifies end-to-end RFC 7523 OIDC Bearer JWT authentication from
# `workspace-controller`'s real `OidcClientAssertionTokenProvider` + `ForgejoGitAdapter` to
# digest-pinned `codeberg.org/forgejo/forgejo:17.0.1-rootless` via native `AuthorizedIntegration`
# backed by digest-pinned `quay.io/keycloak/keycloak:26.8.2` over strict HTTPS with an ephemeral CA
# and zero static PATs or static OIDC client secrets.
#
# Without a working container runtime, fails with exit code 1 when
# E2E_REQUIRE_CONTAINER_RUNTIME=1 (Makefile default) or exits 77 (SKIPPED) when =0.
set -euo pipefail
umask 077

LIVE_TEST="forgejo_keycloak_live_rfc7523_bearer_jwt_reads_repo_and_posts_statuses"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  if [ "${E2E_REQUIRE_CONTAINER_RUNTIME:-0}" = "1" ]; then
    printf 'error: verify-git-jwt-live needs a running container runtime (docker) and E2E_REQUIRE_CONTAINER_RUNTIME=1\n' >&2
    exit 1
  fi
  printf 'SKIPPED: verify-git-jwt-live needs a running container runtime (docker); none found.\n' >&2
  exit 77
fi

for cmd in openssl python3 cargo; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: verify-git-jwt-live requires `%s`\n' "$cmd" >&2
    exit 1
  fi
done

KC_IMAGE="$(awk -F ' [|] ' '$1 == "image" && $2 == "quay.io/keycloak/keycloak" { print $2 ":" $3 }' deps.txt)"
FG_IMAGE="$(awk -F ' [|] ' '$1 == "host-service" && $2 == "codeberg.org/forgejo/forgejo" { print $2 ":" $3 }' deps.txt)"

case "$KC_IMAGE" in
  quay.io/keycloak/keycloak:*@sha256:????????????????????????????????????????????????????????????????) ;;
  *) printf 'error: deps.txt has no digest-pinned quay.io/keycloak/keycloak entry\n' >&2; exit 1 ;;
esac
case "$FG_IMAGE" in
  codeberg.org/forgejo/forgejo:*@sha256:????????????????????????????????????????????????????????????????) ;;
  *) printf 'error: deps.txt has no digest-pinned codeberg.org/forgejo/forgejo entry\n' >&2; exit 1 ;;
esac

if ! cargo test --manifest-path controller/Cargo.toml --locked -p workspace-controller --test git_gate_tests -- --ignored --exact --list "$LIVE_TEST" | grep -qx "${LIVE_TEST}: test"; then
  printf 'error: live test %s not found\n' "$LIVE_TEST" >&2
  exit 1
fi

RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
RUN_LABEL="ws-git-jwt-run=${RUN_ID}"
NET="ws-git-jwt-net-${RUN_ID}"
KC_CTR="ws-git-jwt-kc-${RUN_ID}"
FG_CTR="ws-git-jwt-fg-${RUN_ID}"
TMP="$(mktemp -d)"
chmod 0700 "$TMP"

CLEANUP_DONE=0

cleanup() {
  if [ "$CLEANUP_DONE" -eq 1 ]; then
    return 0
  fi
  CLEANUP_DONE=1
  local rc=0
  local cids nids cid nid
  cids="$(docker ps -aq --filter "label=${RUN_LABEL}" 2>/dev/null || true)"
  for cid in $cids; do
    if ! docker rm -fv "$cid" >/dev/null 2>&1; then
      printf 'warning: failed to remove container %s (label %s)\n' "$cid" "$RUN_LABEL" >&2
      rc=1
    fi
  done
  nids="$(docker network ls -q --filter "label=${RUN_LABEL}" 2>/dev/null || true)"
  for nid in $nids; do
    if ! docker network rm "$nid" >/dev/null 2>&1; then
      printf 'warning: failed to remove Docker network %s (label %s)\n' "$nid" "$RUN_LABEL" >&2
      rc=1
    fi
  done
  if [ -d "$TMP" ]; then
    rm -rf "$TMP" || rc=1
  fi
  return "$rc"
}
trap 'cleanup' EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

mkdir -p "$TMP/ca-private" "$TMP/tls-kc" "$TMP/tls-fg"
chmod 0700 "$TMP/ca-private" "$TMP/tls-kc" "$TMP/tls-fg"

# 1. Generate ephemeral CA (private key kept strictly inside unmounted 0700 ca-private/) +
#    separate leaf TLS keypairs/certs for Keycloak and Forgejo.
openssl genrsa -out "$TMP/ca-private/ca.key" 2048 >/dev/null 2>&1
chmod 0600 "$TMP/ca-private/ca.key"
openssl req -x509 -new -nodes -key "$TMP/ca-private/ca.key" -sha256 -days 2 \
  -subj "/CN=ws-git-jwt-live-ca" -out "$TMP/ca.pem" >/dev/null 2>&1
chmod 0644 "$TMP/ca.pem"

issue_leaf_cert() {
  local name="$1"
  local out_dir="$2"
  local san="$3"
  openssl genrsa -out "${out_dir}/${name}.key" 2048 >/dev/null 2>&1
  openssl req -new -key "${out_dir}/${name}.key" -subj "/CN=${name}" -out "$TMP/ca-private/${name}.csr" >/dev/null 2>&1
  cat > "$TMP/ca-private/${name}.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=${san}
EOF
  openssl x509 -req -in "$TMP/ca-private/${name}.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca-private/ca.key" \
    -CAcreateserial -out "${out_dir}/${name}.pem" -days 2 -sha256 -extfile "$TMP/ca-private/${name}.ext" >/dev/null 2>&1
  chmod 0644 "${out_dir}/${name}.pem"
  if [ "$(id -u)" = "1000" ]; then
    chmod 0600 "${out_dir}/${name}.key"
  else
    chmod 0644 "${out_dir}/${name}.key"
  fi
}

issue_leaf_cert keycloak "$TMP/tls-kc" "DNS:keycloak,DNS:localhost,IP:127.0.0.1"
issue_leaf_cert forgejo "$TMP/tls-fg" "DNS:forgejo,DNS:localhost,IP:127.0.0.1"

# 2. Generate ephemeral RSA-2048 signing keypair + public JWKS for the simulated host Kubernetes SA issuer.
#    The short-lived RS256 client-assertion JWTs are minted right before step 7 so cold pulls cannot expire them.
openssl genrsa -out "$TMP/sa-issuer.key" 2048 >/dev/null 2>&1
chmod 0600 "$TMP/sa-issuer.key"
python3 - "$TMP" <<'PY'
import base64
import json
import pathlib
import subprocess
import sys

tmp = pathlib.Path(sys.argv[1])
key_path = tmp / "sa-issuer.key"

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

mod_hex = subprocess.check_output(
    ["openssl", "rsa", "-in", str(key_path), "-modulus", "-noout"],
    text=True,
).strip().split("=", 1)[1]
n_bytes = bytes.fromhex(mod_hex)
e_bytes = (65537).to_bytes(3, "big")
jwks = {
    "keys": [
        {
            "kty": "RSA",
            "kid": "host-sa-key-1",
            "use": "sig",
            "alg": "RS256",
            "n": b64u(n_bytes),
            "e": b64u(e_bytes),
        }
    ]
}
(tmp / "sa-jwks.json").write_text(json.dumps(jwks), encoding="utf-8")
PY
chmod 0600 "$TMP/sa-jwks.json"

# 3. Start digest-pinned Keycloak 26.8.2 and Forgejo 17.0.1-rootless over strict HTTPS.
#    Tag network and containers with RUN_LABEL so cleanup() removes all run resources even on mid-run failure.
docker network create --label "$RUN_LABEL" "$NET" >/dev/null

KC_ADMIN_USER="kc-live-admin"
KC_ADMIN_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
KC_ENV_FILE="$TMP/kc-bootstrap.env"
install -m 0600 /dev/null "$KC_ENV_FILE"
printf 'KC_BOOTSTRAP_ADMIN_USERNAME=%s\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\n' "$KC_ADMIN_USER" "$KC_ADMIN_PASS" > "$KC_ENV_FILE"

# Mount ONLY individual Keycloak leaf cert/key files (never ca.key or Forgejo's key); pass bootstrap credentials via 0600 --env-file.
docker run -d --label "$RUN_LABEL" --name "$KC_CTR" --network "$NET" --network-alias keycloak \
  -p 127.0.0.1::8443 \
  -v "$TMP/tls-kc/keycloak.pem:/certs/server.pem:ro" \
  -v "$TMP/tls-kc/keycloak.key:/certs/server.key:ro" \
  --env-file "$KC_ENV_FILE" \
  "$KC_IMAGE" start-dev \
  --hostname=https://keycloak:8443 \
  --https-certificate-file=/certs/server.pem \
  --https-certificate-key-file=/certs/server.key >/dev/null
rm -f "$KC_ENV_FILE"

# Omit host bind-mount for /var/lib/gitea so Forgejo uses an anonymous volume deleted by `docker rm -fv`.
# Keep ALLOW_LOCALNETWORKS=false so ALLOWED_DOMAINS=keycloak explicitly gates only the pinned Keycloak host.
docker run -d --label "$RUN_LABEL" --name "$FG_CTR" --network "$NET" --network-alias forgejo \
  -p 127.0.0.1::3000 \
  -v "$TMP/ca.pem:/certs/ca.pem:ro" \
  -v "$TMP/tls-fg/forgejo.pem:/certs/server.pem:ro" \
  -v "$TMP/tls-fg/forgejo.key:/certs/server.key:ro" \
  -e "FORGEJO__security__INSTALL_LOCK=true" \
  -e "FORGEJO__database__DB_TYPE=sqlite3" \
  -e "FORGEJO__server__PROTOCOL=https" \
  -e "FORGEJO__server__CERT_FILE=/certs/server.pem" \
  -e "FORGEJO__server__KEY_FILE=/certs/server.key" \
  -e "FORGEJO__server__DOMAIN=forgejo" \
  -e "FORGEJO__server__ROOT_URL=https://forgejo:3000/" \
  -e "FORGEJO__authorized_integration__ALLOW_LOCALNETWORKS=false" \
  -e "FORGEJO__authorized_integration__ALLOWED_DOMAINS=keycloak" \
  -e "SSL_CERT_FILE=/certs/ca.pem" \
  "$FG_IMAGE" >/dev/null

KC_ADDR="$(docker port "$KC_CTR" 8443/tcp | head -n 1)"
FG_ADDR="$(docker port "$FG_CTR" 3000/tcp | head -n 1)"
KC_URL="https://${KC_ADDR}"
FG_URL="https://${FG_ADDR}"

python3 - "$KC_URL" "$FG_URL" "$TMP/ca.pem" <<'PY'
import ssl
import sys
import time
import urllib.request

kc_url, fg_url, ca_path = sys.argv[1:4]
ctx = ssl.create_default_context(cafile=ca_path)

for label, url in (("Keycloak", f"{kc_url}/realms/master"), ("Forgejo", f"{fg_url}/api/v1/version")):
    for attempt in range(60):
        try:
            with urllib.request.urlopen(url, context=ctx, timeout=3) as resp:
                if resp.status == 200:
                    break
        except Exception:
            pass
        time.sleep(2)
    else:
        raise SystemExit(f"error: {label} at {url} not ready after 120 s")
PY
printf 'Keycloak (%s) ready at %s; Forgejo (%s) ready at %s\n' "$KC_IMAGE" "$KC_URL" "$FG_IMAGE" "$FG_URL"

# 4. Bootstrap Forgejo users/repos/issue/PR using --random-password (zero passwords on host or container CLI argv;
#    ws-controller also uses --random-password with ZERO PAT created) and Keycloak realm + federated-jwt clients.
FG_ADMIN_OUT="$(docker exec "$FG_CTR" forgejo admin user create \
  --username fg-admin --random-password --email fg-admin@example.invalid --admin --must-change-password=false)"
FG_ADMIN_PASS="$(FG_ADMIN_OUT="$FG_ADMIN_OUT" python3 -c '
import os, re, sys
m = re.search(r"generated random password is '\''([^'\'']+)'\''", os.environ["FG_ADMIN_OUT"])
if not m:
    raise SystemExit("error: Forgejo did not report generated random password for fg-admin")
print(m.group(1), end="")
')"
unset FG_ADMIN_OUT
docker exec "$FG_CTR" forgejo admin user create \
  --username ws-controller --random-password --email ws-controller@example.invalid --must-change-password=false >/dev/null

SETUP_JSON="$TMP/setup.json"
KC_TOKEN_FILE="$TMP/kc-master.token"
install -m 0600 /dev/null "$SETUP_JSON"
install -m 0600 /dev/null "$KC_TOKEN_FILE"

KC_ADMIN_USER="$KC_ADMIN_USER" \
KC_ADMIN_PASS="$KC_ADMIN_PASS" \
FG_ADMIN_PASS="$FG_ADMIN_PASS" \
python3 - "$KC_URL" "$FG_URL" "$TMP/ca.pem" "$TMP/sa-jwks.json" "$SETUP_JSON" "$KC_TOKEN_FILE" <<'PY'
import base64
import json
import os
import pathlib
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

kc_url, fg_url, ca_path, jwks_path, out_path, kc_tok_path = sys.argv[1:7]
kc_user = os.environ["KC_ADMIN_USER"]
kc_pass = os.environ["KC_ADMIN_PASS"]
fg_admin_pass = os.environ["FG_ADMIN_PASS"]
ctx = ssl.create_default_context(cafile=ca_path)

def req(method: str, url: str, *, headers=None, body=None, json_body=None):
    hdrs = dict(headers or {})
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    r = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=15) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} {method} {url}: {detail}") from exc

fg_auth = "Basic " + base64.b64encode(f"fg-admin:{fg_admin_pass}".encode()).decode("ascii")
fg_hdrs = {"Authorization": fg_auth}

# Create primary declaration repository and sibling private repository (ws-controller is collaborator on BOTH
# so the negative test proves Forgejo `--repo` scope isolation rather than missing user access).
req("POST", f"{fg_url}/api/v1/user/repos", headers=fg_hdrs, json_body={
    "name": "declarations",
    "private": True,
    "auto_init": True,
    "default_branch": "main",
})
req("PUT", f"{fg_url}/api/v1/repos/fg-admin/declarations/collaborators/ws-controller", headers=fg_hdrs, json_body={
    "permission": "write",
})
req("POST", f"{fg_url}/api/v1/user/repos", headers=fg_hdrs, json_body={
    "name": "other-secret",
    "private": True,
    "auto_init": True,
    "default_branch": "main",
})
req("PUT", f"{fg_url}/api/v1/repos/fg-admin/other-secret/collaborators/ws-controller", headers=fg_hdrs, json_body={
    "permission": "write",
})

# Populate declaration files on main, create a board label & open issue #1, and open PR #2.
inst_yaml = """schema: workspaces/v1
installation:
  name: live-jwt-test
  factory: livefac
  labelPrefix: ws.live.example.invalid
  dataClasses: [normal]
  hostedModelClearance: normal
"""
stream_yaml = """schema: workspaces/v1
stream:
  name: harbor
  lifecycle: active
  usesKernel: false
  boardItem: 1
"""
req("POST", f"{fg_url}/api/v1/repos/fg-admin/declarations/contents/installation.yaml", headers=fg_hdrs, json_body={
    "message": "seed installation.yaml",
    "branch": "main",
    "content": base64.b64encode(inst_yaml.encode()).decode("ascii"),
})
req("POST", f"{fg_url}/api/v1/repos/fg-admin/declarations/contents/streams/harbor.yaml", headers=fg_hdrs, json_body={
    "message": "seed streams/harbor.yaml",
    "branch": "main",
    "content": base64.b64encode(stream_yaml.encode()).decode("ascii"),
})
_, lbl = req("POST", f"{fg_url}/api/v1/repos/fg-admin/declarations/labels", headers=fg_hdrs, json_body={
    "name": "kind/task",
    "color": "#0052cc",
})
_, issue = req("POST", f"{fg_url}/api/v1/repos/fg-admin/declarations/issues", headers=fg_hdrs, json_body={
    "title": "Harbor task",
    "labels": [lbl["id"]],
})
req("POST", f"{fg_url}/api/v1/repos/fg-admin/declarations/branches", headers=fg_hdrs, json_body={
    "new_branch_name": "pr-jwt-check",
    "old_branch_name": "main",
})
_, pr_commit = req("POST", f"{fg_url}/api/v1/repos/fg-admin/declarations/contents/streams/harbor-note.yaml", headers=fg_hdrs, json_body={
    "message": "update stream note",
    "branch": "pr-jwt-check",
    "content": base64.b64encode(b"note: ok\n").decode("ascii"),
})
_, pr = req("POST", f"{fg_url}/api/v1/repos/fg-admin/declarations/pulls", headers=fg_hdrs, json_body={
    "title": "PR for live OIDC JWT proof",
    "head": "pr-jwt-check",
    "base": "main",
})
head_sha = pr["head"]["sha"]

# Configure Keycloak realm `ws-live`, `jwt-authorization-grant` IdP, and RFC 7523 `federated-jwt` clients.
_, tok = req(
    "POST",
    f"{kc_url}/realms/master/protocol/openid-connect/token",
    headers={"Content-Type": "application/x-www-form-urlencoded"},
    body=urllib.parse.urlencode({
        "grant_type": "password",
        "client_id": "admin-cli",
        "username": kc_user,
        "password": kc_pass,
    }).encode(),
)
kc_hdrs = {"Authorization": f"Bearer {tok['access_token']}"}

req("POST", f"{kc_url}/admin/realms", headers=kc_hdrs, json_body={"realm": "ws-live", "enabled": True})
req("POST", f"{kc_url}/admin/realms/ws-live/identity-provider/instances", headers=kc_hdrs, json_body={
    "alias": "host-k8s",
    "providerId": "oidc",
    "enabled": True,
    "hideOnLogin": True,
    "config": {
        "issuer": "https://k8s-issuer.example.invalid",
        "useJwksUrl": "false",
        "validateSignature": "true",
        "allowedClockSkew": "0",
        "supportsClientAssertions": "true",
        "supportsClientAssertionReuse": "true",
        "fedClientAssertionMaxExp": "600",
        "publicKeySignatureVerifier": pathlib.Path(jwks_path).read_text(encoding="utf-8"),
    },
})

# Optional scope `kc-admin-api` granting realm-management `manage-clients` (strictly disjoint from Forgejo).
_, existing_scopes = req("GET", f"{kc_url}/admin/realms/ws-live/client-scopes", headers=kc_hdrs)
kc_admin_scope_id = next((s["id"] for s in existing_scopes if s["name"] == "kc-admin-api"), None)
if kc_admin_scope_id is None:
    req("POST", f"{kc_url}/admin/realms/ws-live/client-scopes", headers=kc_hdrs, json_body={
        "name": "kc-admin-api",
        "protocol": "openid-connect",
        "attributes": {"include.in.token.scope": "true"},
    })
    _, scopes = req("GET", f"{kc_url}/admin/realms/ws-live/client-scopes", headers=kc_hdrs)
    kc_admin_scope_id = next(s["id"] for s in scopes if s["name"] == "kc-admin-api")
_, clients_list = req("GET", f"{kc_url}/admin/realms/ws-live/clients?clientId=realm-management", headers=kc_hdrs)
rm_client_id = clients_list[0]["id"]
_, manage_clients_role = req("GET", f"{kc_url}/admin/realms/ws-live/clients/{rm_client_id}/roles/manage-clients", headers=kc_hdrs)
req("POST", f"{kc_url}/admin/realms/ws-live/client-scopes/{kc_admin_scope_id}/scope-mappings/clients/{rm_client_id}",
    headers=kc_hdrs, json_body=[manage_clients_role])

def create_fed_client(client_id: str, sa_sub: str, grant_admin_scope: bool) -> str:
    req("POST", f"{kc_url}/admin/realms/ws-live/clients", headers=kc_hdrs, json_body={
        "clientId": client_id,
        "enabled": True,
        "protocol": "openid-connect",
        "publicClient": False,
        "serviceAccountsEnabled": True,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "fullScopeAllowed": False,
        "defaultClientScopes": ["basic"],
        "optionalClientScopes": ["kc-admin-api"] if grant_admin_scope else [],
        "clientAuthenticatorType": "federated-jwt",
        "attributes": {
            "jwt.credential.issuer": "host-k8s",
            "jwt.credential.sub": sa_sub,
        },
    })
    _, cl = req("GET", f"{kc_url}/admin/realms/ws-live/clients?clientId={client_id}", headers=kc_hdrs)
    cid = cl[0]["id"]
    if grant_admin_scope:
        _, sa_user = req("GET", f"{kc_url}/admin/realms/ws-live/clients/{cid}/service-account-user", headers=kc_hdrs)
        req("POST", f"{kc_url}/admin/realms/ws-live/users/{sa_user['id']}/role-mappings/clients/{rm_client_id}",
            headers=kc_hdrs, json_body=[manage_clients_role])
    return cid

ctrl_cid = create_fed_client("workspace-controller", "system:serviceaccount:ws-ctrl:workspace-controller-sa", True)
wrong_cid = create_fed_client("wrong-client", "system:serviceaccount:ws-ctrl:wrong-client-sa", False)

pathlib.Path(kc_tok_path).write_text(tok["access_token"], encoding="utf-8")
pathlib.Path(out_path).write_text(json.dumps({
    "head_sha": head_sha,
    "pr_number": pr["number"],
    "issue_number": issue["number"],
    "ctrl_cid": ctrl_cid,
    "wrong_cid": wrong_cid,
}), encoding="utf-8")
PY

# 5. Create native Forgejo 17.0.1 AuthorizedIntegration (zero static PAT, pinned to `azp=workspace-controller`
#    and scoped strictly to `fg-admin/declarations` with `write:repository,read:issue,write:issue`).
AI_OUTPUT="$(docker exec "$FG_CTR" forgejo admin user create-authorized-integration \
  --username ws-controller \
  --name workspace-controller-oidc \
  --issuer https://keycloak:8443/realms/ws-live \
  --claim-eq azp=workspace-controller \
  --scope write:repository,read:issue,write:issue \
  --repo fg-admin/declarations)"

# 6. Wire the returned single-value audience `u:<uid>:<uuid>` onto optional Keycloak client scope `forgejo-api`
#    for BOTH `workspace-controller` and `wrong-client` (proving Forgejo enforces `--claim-eq azp`).
EXPECTED_AUD="$(python3 - "$KC_URL" "$TMP/ca.pem" "$SETUP_JSON" "$KC_TOKEN_FILE" "$AI_OUTPUT" <<'PY'
import json
import pathlib
import re
import ssl
import sys
import urllib.request

kc_url, ca_path, setup_path, kc_tok_path, ai_out = sys.argv[1:6]
ctx = ssl.create_default_context(cafile=ca_path)
setup = json.loads(pathlib.Path(setup_path).read_text(encoding="utf-8"))
kc_token = pathlib.Path(kc_tok_path).read_text(encoding="utf-8").strip()
m = re.search(r'"audience"\s*:\s*"([^"]+)"', ai_out)
if not m:
    raise SystemExit(f"error: could not parse audience from Forgejo AuthorizedIntegration output: {ai_out!r}")
aud = m.group(1)

kc_hdrs = {"Authorization": f"Bearer {kc_token}", "Content-Type": "application/json"}

def req(method: str, url: str, json_body=None):
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    r = urllib.request.Request(url, data=data, headers=kc_hdrs, method=method)
    with urllib.request.urlopen(r, context=ctx, timeout=15) as resp:
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8")) if raw else None

req("POST", f"{kc_url}/admin/realms/ws-live/client-scopes", json_body={
    "name": "forgejo-api",
    "protocol": "openid-connect",
    "attributes": {"include.in.token.scope": "true"},
    "protocolMappers": [
        {
            "name": "forgejo-aud",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-audience-mapper",
            "config": {
                "included.custom.audience": aud,
                "id.token.claim": "false",
                "access.token.claim": "true",
            },
        }
    ],
})
_, scopes = req("GET", f"{kc_url}/admin/realms/ws-live/client-scopes")
fg_scope_id = next(s["id"] for s in scopes if s["name"] == "forgejo-api")
for cid in (setup["ctrl_cid"], setup["wrong_cid"]):
    req("PUT", f"{kc_url}/admin/realms/ws-live/clients/{cid}/optional-client-scopes/{fg_scope_id}")
print(aud)
PY
)"
rm -f "$KC_TOKEN_FILE"
printf 'Forgejo AuthorizedIntegration ready (aud=%s)\n' "$EXPECTED_AUD"

HEAD_SHA="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["head_sha"])' "$SETUP_JSON")"
PR_NUMBER="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["pr_number"])' "$SETUP_JSON")"
ISSUE_NUMBER="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["issue_number"])' "$SETUP_JSON")"

# 7. Mint fresh short-lived RS256 SA client-assertion JWTs right before running `cargo test`
#    so slow cold image pulls or container startup can never expire them mid-setup.
python3 - "$TMP" <<'PY'
import base64
import json
import pathlib
import subprocess
import sys
import time
import uuid

tmp = pathlib.Path(sys.argv[1])
key_path = tmp / "sa-issuer.key"

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def sign_jwt(sub: str, aud: str) -> str:
    now = int(time.time())
    hdr = b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "host-sa-key-1"}, separators=(",", ":")).encode())
    payload = b64u(
        json.dumps(
            {
                "iss": "https://k8s-issuer.example.invalid",
                "sub": sub,
                "aud": aud,
                "iat": now - 5,
                "nbf": now - 5,
                "exp": now + 580,
                "jti": str(uuid.uuid4()),
            },
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{hdr}.{payload}".encode("ascii")
    sig = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", str(key_path)],
        input=signing_input,
    )
    return f"{hdr}.{payload}.{b64u(sig)}"

realm_iss = "https://keycloak:8443/realms/ws-live"
(tmp / "sa.jwt").write_text(sign_jwt("system:serviceaccount:ws-ctrl:workspace-controller-sa", realm_iss), encoding="utf-8")
(tmp / "wrong-sa.jwt").write_text(sign_jwt("system:serviceaccount:ws-ctrl:wrong-client-sa", realm_iss), encoding="utf-8")
PY
chmod 0600 "$TMP/sa.jwt" "$TMP/wrong-sa.jwt"

# 8. Run the real workspace-controller Rust integration test with ZERO static PATs or client secrets.
WS_GIT_JWT_LIVE_TOKEN_ENDPOINT="${KC_URL}/realms/ws-live/protocol/openid-connect/token" \
WS_GIT_JWT_LIVE_KEYCLOAK_ADMIN_URL="${KC_URL}/admin/realms/ws-live/clients" \
WS_GIT_JWT_LIVE_FORGEJO_API_URL="${FG_URL}/api/v1" \
WS_GIT_JWT_LIVE_CA_BUNDLE="${TMP}/ca.pem" \
WS_GIT_JWT_LIVE_SA_JWT_FILE="${TMP}/sa.jwt" \
WS_GIT_JWT_LIVE_WRONG_SA_JWT_FILE="${TMP}/wrong-sa.jwt" \
WS_GIT_JWT_LIVE_CLIENT_ID="workspace-controller" \
WS_GIT_JWT_LIVE_WRONG_CLIENT_ID="wrong-client" \
WS_GIT_JWT_LIVE_OIDC_SCOPE="forgejo-api" \
WS_GIT_JWT_LIVE_EXPECTED_AUD="${EXPECTED_AUD}" \
WS_GIT_JWT_LIVE_REPO="fg-admin/declarations" \
WS_GIT_JWT_LIVE_FORBIDDEN_REPO="fg-admin/other-secret" \
WS_GIT_JWT_LIVE_HEAD_SHA="${HEAD_SHA}" \
WS_GIT_JWT_LIVE_PR_NUMBER="${PR_NUMBER}" \
WS_GIT_JWT_LIVE_ISSUE_NUMBER="${ISSUE_NUMBER}" \
cargo test --manifest-path controller/Cargo.toml --locked -p workspace-controller --test git_gate_tests -- --ignored --nocapture --exact "$LIVE_TEST"
