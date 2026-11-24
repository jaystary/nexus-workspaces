# Feature: WS6
"""Workload side of the identity host probe; runs inside Stream and controller pods.

It presents a service-account token as RFC 7523 client assertion and prints one JSON line per
exchange with the HTTP status, Keycloak's reason, the key id and decoded claims, never a token.
A fresh token comes from the pod's own Stream API (TokenRequest for its own service account,
with the standard in-cluster credential). Usage: `workload.py idle | exchange <json> |
tokenrequest <json> | reuse <json>`; `exchange` reads the token from `tokenFile` or, when absent,
from stdin.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import sys
import time
import urllib.parse

ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
CTX = ssl.create_default_context(cadata=os.environ["CA_PEM"])
IN_CLUSTER = "/var/run/secrets/kubernetes.io/serviceaccount"


def claims(token, part=1):
    """The token's claims, or with `part=0` its header."""
    try:
        seg = token.split(".")[part]
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except (IndexError, ValueError):
        return {}


def request(url, method="GET", body=None, headers=None, ctx=CTX, connect=None):
    """HTTPS to the URL's host name, dialled at `connect` or CONNECT_IP (no cluster DNS needed)."""
    parts = urllib.parse.urlsplit(url)
    port = parts.port or 443
    sock = socket.create_connection((connect or os.environ.get("CONNECT_IP") or parts.hostname, port), timeout=20)
    conn = http.client.HTTPSConnection(parts.hostname, port, context=ctx)
    conn.sock = ctx.wrap_socket(sock, server_hostname=parts.hostname)
    path = parts.path + (f"?{parts.query}" if parts.query else "")
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    try:
        return resp.status, json.loads(raw) if raw else None
    except ValueError:
        return resp.status, None


def exchange(cfg, token):
    form = {
        "grant_type": "client_credentials",
        "client_id": cfg["clientId"],
        "client_assertion_type": ASSERTION_TYPE,
        "client_assertion": token,
    }
    if cfg.get("scope"):
        form["scope"] = cfg["scope"]
    status, body = request(
        cfg["tokenUrl"],
        "POST",
        urllib.parse.urlencode(form),
        {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    a = claims(token)
    out = {
        "client": cfg["clientId"],
        "status": status,
        "assertion": {k: a.get(k) for k in ("iss", "sub", "aud", "iat", "exp")},
        "kid": claims(token, 0).get("kid"),
        "assertionSha": hashlib.sha256(token.encode()).hexdigest()[:12],
        "at": int(time.time()),
    }
    body = body if isinstance(body, dict) else {}
    if status != 200:
        out["error"] = body.get("error")
        out["reason"] = body.get("error_description")
        return out, None
    access = body.get("access_token", "")
    c = claims(access)
    out["access"] = {
        "iss": c.get("iss"),
        "azp": c.get("azp"),
        "scope": c.get("scope"),
        "aud": c.get("aud"),
        "realmManagementRoles": sorted((c.get("resource_access") or {}).get("realm-management", {}).get("roles", [])),
    }
    if cfg.get("adminProbeUrl"):
        out["adminApiStatus"] = request(cfg["adminProbeUrl"], headers={"Authorization": "Bearer " + access})[0]
    return out, access


def read_token(cfg):
    if cfg.get("tokenFile"):
        with open(cfg["tokenFile"], encoding="ascii") as fh:
            return fh.read().strip()
    return sys.stdin.read().strip()


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}, sort_keys=True), flush=True)


def token_request(cfg):
    """TokenRequest for the pod's own service account at its own Stream API, authenticated with
    the in-cluster credential; returns the status, the fresh token (or None) and the API's reason."""
    with open(f"{IN_CLUSTER}/token", encoding="ascii") as fh:
        api_token = fh.read().strip()
    with open(f"{IN_CLUSTER}/namespace", encoding="ascii") as fh:
        namespace = fh.read().strip()
    account = claims(api_token).get("sub", "").rsplit(":", 1)[-1]
    body = {
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": {"audiences": [cfg["audience"]], "expirationSeconds": cfg["expirationSeconds"]},
    }
    status, value = request(
        f"https://kubernetes.default.svc:{os.environ['KUBERNETES_SERVICE_PORT']}/api/v1/namespaces/{namespace}/serviceaccounts/{account}/token",
        "POST",
        json.dumps(body),
        {"Content-Type": "application/json", "Accept": "application/json", "Authorization": "Bearer " + api_token},
        ctx=ssl.create_default_context(cafile=f"{IN_CLUSTER}/ca.crt"),
        connect=os.environ["KUBERNETES_SERVICE_HOST"],
    )
    value = value if isinstance(value, dict) else {}
    token = (value.get("status") or {}).get("token") if status == 201 else None
    return status, token, None if token else value.get("message")


def token_request_line(status, token, reason):
    c = claims(token) if token else {}
    return {"status": status, "reason": reason, "token": {k: c.get(k) for k in ("iss", "sub", "aud", "iat", "exp")} if token else None}


def wait_past_age(token, max_age):
    time.sleep(max(0, claims(token).get("iat", 0) + max_age + 30 - time.time()))


def reuse(cfg):
    """Keycloak accepts an assertion again until it is `maxAgeSeconds` old. The mounted token is
    presented twice inside that age and once past it; then a fresh token from TokenRequest is
    presented, again inside its age and once past it."""
    max_age = cfg["maxAgeSeconds"]
    mounted = read_token(cfg)
    emit("exchange", step="mounted", **exchange(cfg, mounted)[0])
    time.sleep(cfg["repeatAfterSeconds"])
    emit("exchange", step="mounted again", **exchange(cfg, mounted)[0])
    wait_past_age(mounted, max_age)
    emit("exchange", step="mounted past the age", **exchange(cfg, mounted)[0])
    status, fresh, reason = token_request(cfg)
    emit("token request", **token_request_line(status, fresh, reason))
    if fresh:
        emit("exchange", step="fresh", **exchange(cfg, fresh)[0])
        time.sleep(cfg["repeatAfterSeconds"])
        emit("exchange", step="fresh again", **exchange(cfg, fresh)[0])
        wait_past_age(fresh, max_age)
        emit("exchange", step="fresh past the age", **exchange(cfg, fresh)[0])
    emit("done")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "exchange":
        conf = json.loads(sys.argv[2])
        print(json.dumps(exchange(conf, read_token(conf))[0], sort_keys=True))
        sys.exit(0)
    if mode == "tokenrequest":
        print(json.dumps(token_request_line(*token_request(json.loads(sys.argv[2]))), sort_keys=True))
        sys.exit(0)
    if mode == "reuse":
        reuse(json.loads(sys.argv[2]))
    while True:
        time.sleep(3600)
