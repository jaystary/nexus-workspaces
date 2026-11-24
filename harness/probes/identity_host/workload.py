# Feature: WS6
"""Workload side of the identity host probe; runs inside Stream and controller pods.

It presents a projected service-account token as RFC 7523 client assertion and prints one JSON
line per exchange with the HTTP status, Keycloak's reason and decoded claims, never a token.
Usage: `workload.py idle | exchange <json> | reuse <json>`; `exchange` reads the token from
`tokenFile` or, when absent, from stdin.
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


def claims(token):
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return {}


def request(url, method="GET", body=None, headers=None):
    """HTTPS to the URL's host name, optionally dialled at CONNECT_IP (no cluster DNS needed)."""
    parts = urllib.parse.urlsplit(url)
    port = parts.port or 443
    sock = socket.create_connection((os.environ.get("CONNECT_IP") or parts.hostname, port), timeout=20)
    conn = http.client.HTTPSConnection(parts.hostname, port, context=CTX)
    conn.sock = CTX.wrap_socket(sock, server_hostname=parts.hostname)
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


def reuse(cfg):
    """Presents one projected token twice within its age, then the kubelet's refreshed token."""
    first = read_token(cfg)
    issued = claims(first).get("iat", 0)
    emit("exchange", step="first", **exchange(cfg, first)[0])
    time.sleep(cfg["repeatAfterSeconds"])
    emit("exchange", step="same token again", **exchange(cfg, first)[0])
    deadline = time.time() + cfg["refreshWaitSeconds"]
    while time.time() < deadline:
        current = read_token(cfg)
        if current != first:
            c = claims(current)
            emit("refreshed", afterSeconds=int(time.time()) - issued, iat=c.get("iat"), exp=c.get("exp"), previousExp=claims(first).get("exp"))
            emit("exchange", step="refreshed token", **exchange(cfg, current)[0])
            break
        time.sleep(5)
    else:
        emit("not refreshed", waitedSeconds=cfg["refreshWaitSeconds"], previousExp=claims(first).get("exp"))
        emit("exchange", step="unrefreshed token after the wait", **exchange(cfg, first)[0])
    emit("done")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "exchange":
        conf = json.loads(sys.argv[2])
        print(json.dumps(exchange(conf, read_token(conf))[0], sort_keys=True))
        sys.exit(0)
    if mode == "reuse":
        reuse(json.loads(sys.argv[2]))
    while True:
        time.sleep(3600)
