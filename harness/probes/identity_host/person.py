# Feature: WS6, WS-UX-1
"""A person's side of the identity host probe; runs inside the probe's person pod.

It signs in at the realm's login form like a browser does, with a synthetic user's password read
from stdin, then: fetches the Stream's kubeconfig from the connect page through oauth2-proxy, and
lists the Stream's namespaces with an ID token of the Stream's login client (`stream-<name>-login`,
PKCE S256, the token kubelogin would hold). It prints one JSON line with statuses and checked facts,
never a password, cookie or token. Usage: `person.py <json>` with the password on stdin.
"""

from __future__ import annotations

import base64
import hashlib
import html
import http.client
import json
import os
import re
import secrets
import ssl
import sys
import urllib.parse

KC_CTX = ssl.create_default_context(cadata=os.environ["CA_PEM"])


def fetch(url, method="GET", body=None, cookies=None, ctx=None, bearer=None):
    """One request, redirects not followed: status, headers (lower-case names, lists), body."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, context=ctx or KC_CTX, timeout=30)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=30)
    headers = {"Accept": "application/json"} if bearer else {}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if body is not None:
        body = urllib.parse.urlencode(body).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, parts.path + (f"?{parts.query}" if parts.query else ""), body=body, headers=headers)
    resp = conn.getresponse()
    hdrs = {}
    for k, v in resp.getheaders():
        hdrs.setdefault(k.lower(), []).append(v)
    raw = resp.read()
    conn.close()
    return resp.status, hdrs, raw


def keep_cookies(jar, hdrs):
    # Cookies are kept by hand: the connect page's are Secure but reached over plain HTTP inside the cluster.
    for line in hdrs.get("set-cookie", []):
        name, _, rest = line.partition("=")
        jar[name.strip()] = rest.split(";", 1)[0]


def location(hdrs):
    return (hdrs.get("location") or [""])[0]


def sign_in(auth_url, user, password):
    """The realm's login form for `auth_url`; returns the redirect Keycloak answers with."""
    jar = {}
    status, hdrs, raw = fetch(auth_url)
    keep_cookies(jar, hdrs)
    form = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', raw.decode(errors="replace"))
    if status != 200 or not form:
        raise SystemExit(json.dumps({"ok": False, "step": "login form", "status": status}))
    status, hdrs, _ = fetch(html.unescape(form.group(1)), "POST", {"username": user, "password": password, "credentialId": ""}, jar)
    if status != 302:
        raise SystemExit(json.dumps({"ok": False, "step": "login", "status": status}))
    return location(hdrs)


def connect_page(cfg, password):
    """oauth2-proxy's sign-in, then the page and the Stream's kubeconfig."""
    base, jar = cfg["connectUrl"].rstrip("/"), {}
    status, hdrs, _ = fetch(f"{base}/oauth2/start?rd=%2F")
    keep_cookies(jar, hdrs)
    if status != 302:
        raise SystemExit(json.dumps({"ok": False, "step": "connect start", "status": status}))
    back = urllib.parse.urlsplit(sign_in(location(hdrs), cfg["user"], password))
    # Keycloak sends the browser to the page's public address; the probe reaches the same proxy by its Service.
    status, hdrs, _ = fetch(f"{base}{back.path}?{back.query}", cookies=jar)
    keep_cookies(jar, hdrs)
    page_status, _, page = fetch(f"{base}/", cookies=jar)
    kc_status, kc_hdrs, kubeconfig = fetch(f"{base}/kubeconfig/{cfg['stream']}", cookies=jar)
    err_status, _, err_body = fetch(f"{base}/oauth2/callback?code=probe-missing-csrf&state=probe-state")
    err_text = err_body.decode(errors="replace")
    text = kubeconfig.decode(errors="replace") if kc_status == 200 else ""
    ca = re.search(r"certificate-authority-data:\s*(\S+)", text)
    return {
        "callback": status,
        "page": page_status,
        "pageNamesStream": cfg["stream"] in page.decode(errors="replace"),
        "kubeconfig": kc_status,
        "kubeconfigLoginClient": f"--oidc-client-id=stream-{cfg['stream']}-login" in text,
        "kubeconfigIssuer": f"--oidc-issuer-url={cfg['issuer']}" in text,
        "kubeconfigNoToken": "token:" not in text and "client-key-data" not in text,
        "attachment": "attachment" in (kc_hdrs.get("content-disposition") or [""])[0],
        "errorPageStatus": err_status,
        "errorPageCustom": (
            'href="/">Continue / Sign in again</a>' in err_text
            and "#0b101b" in err_text
            and "<script" not in err_text.lower()
            and "bulma" not in err_text.lower()
        ),
    }, (base64.b64decode(ca.group(1)).decode() if ca else None)


def stream_token(cfg, password):
    """The authorization code flow with PKCE of the Stream's login client: its ID token."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    redirect, client = cfg["loginRedirect"], f"stream-{cfg['stream']}-login"
    query = urllib.parse.urlencode({
        "client_id": client, "response_type": "code", "scope": "openid", "redirect_uri": redirect,
        "state": secrets.token_urlsafe(12), "nonce": secrets.token_urlsafe(12),
        "code_challenge": challenge, "code_challenge_method": "S256",
    })
    back = sign_in(f"{cfg['issuer']}/protocol/openid-connect/auth?{query}", cfg["user"], password)
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(back).query).get("code", [""])[0]
    status, _, raw = fetch(f"{cfg['issuer']}/protocol/openid-connect/token", "POST", {
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "client_id": client, "code_verifier": verifier,
    })
    if status != 200:
        raise SystemExit(json.dumps({"ok": False, "step": "login client token", "status": status}))
    return json.loads(raw)["id_token"]


def claims(token):
    seg = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def main():
    cfg = json.loads(sys.argv[1])
    password = sys.stdin.read().strip()
    page, stream_ca = connect_page(cfg, password)
    token = stream_token(cfg, password)
    c = claims(token)
    api = cfg["apiUrl"].rstrip("/")
    # The Stream's CA from the kubeconfig the page handed out; without one (a 404) the probe's own copy of it.
    ctx = ssl.create_default_context(cadata=stream_ca or cfg["streamCa"])
    status, _, raw = fetch(f"{api}/api/v1/namespaces", ctx=ctx, bearer=token)
    names = sorted(i["metadata"]["name"] for i in json.loads(raw).get("items", [])) if status == 200 else []
    print(json.dumps({
        "ok": True,
        "connect": page,
        "token": {"aud": c.get("aud"), "groups": c.get("groups"), "human": c.get("human"), "lifetime": c.get("exp", 0) - c.get("iat", 0)},
        "namespaces": {"status": status, "names": names},
    }, sort_keys=True))


if __name__ == "__main__":
    main()
