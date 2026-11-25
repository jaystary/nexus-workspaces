# Feature: WS6
"""Keycloak admin steps of the identity host probe; runs inside the probe's admin pod.

The admin password reaches this script only through the pod's environment (a Secret of the
probe's namespace); it never prints a password or a token. Usage: `kc_admin.py <op> <json>`.
"""

from __future__ import annotations

import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ["KC_URL"].rstrip("/")
CTX = ssl.create_default_context(cadata=os.environ["CA_PEM"])
ADMIN_SCOPE = "kc-admin-api"
CONTROLLER_ROLES = ("manage-clients", "manage-identity-providers")


def call(method, path, token=None, body=None, form=None):
    headers = {"Accept": "application/json"}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=30) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as err:
        status, raw = err.code, err.read()
    try:
        value = json.loads(raw) if raw else None
    except ValueError:
        value = raw.decode(errors="replace")[:500]
    return status, value


def admin_token():
    status, value = call(
        "POST",
        "/realms/master/protocol/openid-connect/token",
        form={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": os.environ["KC_ADMIN_USER"],
            "password": os.environ["KC_ADMIN_PASSWORD"],
        },
    )
    if status != 200:
        raise SystemExit(json.dumps({"ok": False, "step": "admin token", "status": status}))
    return value["access_token"]


def need(status, allowed, step, value=None):
    if status not in allowed:
        raise SystemExit(json.dumps({"ok": False, "step": step, "status": status, "detail": value}))


def client_uuid(tok, realm, client_id):
    status, value = call("GET", f"/admin/realms/{realm}/clients?clientId={urllib.parse.quote(client_id)}", tok)
    need(status, (200,), f"find client {client_id}", value)
    return value[0]["id"] if value else None


ALLOWED_CLIENT_ADMIN_MAPPERS = (
    "oidc-audience-mapper,oidc-group-membership-mapper,oidc-hardcoded-claim-mapper"
)


def setup(cfg):
    """Creates the realm, the controller's host provider and client as SPEC.md section 7.1 states."""
    tok = admin_token()
    realm = cfg["realm"]
    status, value = call(
        "POST",
        "/admin/realms",
        tok,
        {
            "realm": realm,
            "enabled": True,
            "attributes": {
                "allowedProtocolMapperTypesForClientAdministrators": ALLOWED_CLIENT_ADMIN_MAPPERS,
            },
        },
    )
    need(status, (201, 409), "create realm", value)
    if status == 409:
        st_get, existing_realm = call("GET", f"/admin/realms/{realm}", tok)
        need(st_get, (200,), "read existing realm", existing_realm)
        attrs = dict(existing_realm.get("attributes") or {})
        if attrs.get("allowedProtocolMapperTypesForClientAdministrators") != ALLOWED_CLIENT_ADMIN_MAPPERS:
            attrs["allowedProtocolMapperTypesForClientAdministrators"] = ALLOWED_CLIENT_ADMIN_MAPPERS
            existing_realm["attributes"] = attrs
            st_put, put_val = call("PUT", f"/admin/realms/{realm}", tok, existing_realm)
            need(st_put, (204,), "update realm allowed protocol mappers", put_val)
    base = f"/admin/realms/{realm}"
    status, scopes = call("GET", f"{base}/client-scopes", tok)
    need(status, (200,), "list client scopes", scopes)
    scope_id = next(s["id"] for s in scopes if s["name"] == ADMIN_SCOPE)
    rm_uuid = client_uuid(tok, realm, "realm-management")
    roles = []
    for role in CONTROLLER_ROLES:
        status, value = call("GET", f"{base}/clients/{rm_uuid}/roles/{role}", tok)
        need(status, (200,), f"read role {role}", value)
        roles.append(value)
    status, value = call("POST", f"{base}/client-scopes/{scope_id}/scope-mappings/clients/{rm_uuid}", tok, roles)
    need(status, (204,), "map roles onto the admin scope", value)
    host_idp = f"{base}/identity-provider/instances/{cfg['hostIdp']['alias']}"
    if call("GET", host_idp, tok)[0] == 200:
        status, value = call("PUT", host_idp, tok, cfg["hostIdp"])
        need(status, (204,), "update host identity provider", value)
    else:
        status, value = call("POST", f"{base}/identity-provider/instances", tok, cfg["hostIdp"])
        need(status, (201,), "create host identity provider", value)
    ctrl = cfg["controller"]
    status, value = call(
        "POST",
        f"{base}/clients",
        tok,
        {
            "clientId": ctrl["clientId"],
            "enabled": True,
            "publicClient": False,
            "serviceAccountsEnabled": True,
            "standardFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            "fullScopeAllowed": False,
            "clientAuthenticatorType": "federated-jwt",
            "attributes": {
                "jwt.credential.issuer": cfg["hostIdp"]["alias"],
                "jwt.credential.sub": ctrl["subject"],
            },
        },
    )
    need(status, (201, 409), "create controller client", value)
    ctrl_uuid = client_uuid(tok, realm, ctrl["clientId"])
    status, sa_user = call("GET", f"{base}/clients/{ctrl_uuid}/service-account-user", tok)
    need(status, (200,), "read controller service account", sa_user)
    status, value = call("POST", f"{base}/users/{sa_user['id']}/role-mappings/clients/{rm_uuid}", tok, roles)
    need(status, (204,), "grant controller roles", value)
    status, value = call("PUT", f"{base}/clients/{ctrl_uuid}/optional-client-scopes/{scope_id}", tok)
    need(status, (204,), "admin scope optional on the controller client", value)
    status, idp = call("GET", f"{base}/identity-provider/instances/{cfg['hostIdp']['alias']}", tok)
    need(status, (200,), "read host identity provider", idp)
    return {"ok": True, "hostIdp": {"providerId": idp.get("providerId"), "config": idp.get("config")}}


def state(cfg):
    """Reports, per Stream client id, the provider (issuer, key ids) and the client binding."""
    tok = admin_token()
    base = f"/admin/realms/{cfg['realm']}"
    out = {}
    for alias in cfg["aliases"]:
        entry = {"idp": None, "client": None, "loginClient": None}
        status, idp = call("GET", f"{base}/identity-provider/instances/{alias}", tok)
        if status == 200:
            conf = idp.get("config") or {}
            try:
                kids = sorted(k.get("kid", "") for k in json.loads(conf.get("publicKeySignatureVerifier", "{}")).get("keys", []))
            except ValueError:
                kids = ["unparseable"]
            entry["idp"] = {"issuer": conf.get("issuer"), "kids": kids, "reuse": conf.get("supportsClientAssertionReuse"), "maxAge": conf.get("fedClientAssertionMaxExp")}
        else:
            need(status, (404,), f"read provider {alias}", idp)
        uuid = client_uuid(tok, cfg["realm"], alias)
        if uuid:
            status, client = call("GET", f"{base}/clients/{uuid}", tok)
            need(status, (200,), f"read client {alias}", client)
            attrs = client.get("attributes") or {}
            entry["client"] = {
                "authenticator": client.get("clientAuthenticatorType"),
                "issuerAlias": attrs.get("jwt.credential.issuer"),
                "subject": attrs.get("jwt.credential.sub"),
            }
        login_alias = f"{alias}-login"
        login_uuid = client_uuid(tok, cfg["realm"], login_alias)
        if login_uuid:
            status, login_client = call("GET", f"{base}/clients/{login_uuid}", tok)
            need(status, (200,), f"read login client {login_alias}", login_client)
            st_m, mappers = call("GET", f"{base}/clients/{login_uuid}/protocol-mappers/models", tok)
            need(st_m, (200,), f"read login client mappers {login_alias}", mappers)
            lattrs = login_client.get("attributes") or {}
            entry["loginClient"] = {
                "publicClient": login_client.get("publicClient"),
                "standardFlowEnabled": login_client.get("standardFlowEnabled"),
                "fullScopeAllowed": login_client.get("fullScopeAllowed"),
                "pkceMethod": lattrs.get("pkce.code.challenge.method"),
                "accessTokenLifespan": lattrs.get("access.token.lifespan"),
                "mappers": sorted(m.get("name", "") for m in (mappers or [])),
            }
        out[alias] = entry
    return {"ok": True, "streams": out}


def drop(cfg):
    """Deletes the probe's realm and reports whether it is gone."""
    tok = admin_token()
    status, body = call("DELETE", f"/admin/realms/{cfg['realm']}", tok)
    need(status, (204, 404), f"delete realm {cfg['realm']}", body)
    status, _ = call("GET", f"/admin/realms/{cfg['realm']}", tok)
    return {"ok": status == 404, "realmGone": status == 404}


def group(tok, base, parent_id, name):
    """The id of the group `name` under `parent_id` (the realm's top level when None), made if absent."""
    path = f"{base}/groups/{parent_id}/children" if parent_id else f"{base}/groups"

    def find():
        status, found = call("GET", f"{path}?max=1000&briefRepresentation=true", tok)
        need(status, (200,), f"list groups under {parent_id or 'the realm'}", found)
        return next((g["id"] for g in found if g.get("name") == name), None)

    gid = find()
    if gid:
        return gid
    status, value = call("POST", path, tok, {"name": name})
    need(status, (201,), f"create group {name}", value)
    return find()


def people(cfg):
    """Stands in for the installation base (SPEC.md section 5.7): the groups of each Stream, the
    connect page's client with its group mapper, and synthetic users with their groups. The
    passwords and the client secret come in `cfg`, read from stdin."""
    tok = admin_token()
    base = f"/admin/realms/{cfg['realm']}"
    factory_id = group(tok, base, None, cfg["factory"])
    groups = {}
    for stream in cfg["streams"]:
        stream_id = group(tok, base, factory_id, stream)
        for role in ("admin", "gitops", "lead"):
            groups[f"/{cfg['factory']}/{stream}/{role}"] = group(tok, base, stream_id, role)
    conn = cfg["connect"]
    status, value = call("POST", f"{base}/clients", tok, {
        "clientId": conn["clientId"], "enabled": True, "publicClient": False, "secret": conn["secret"],
        "standardFlowEnabled": True, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False, "fullScopeAllowed": False, "redirectUris": [conn["redirectUri"]],
        "attributes": {"pkce.code.challenge.method": "S256"},
        "protocolMappers": [{
            "name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
            "config": {"claim.name": cfg["groupClaim"], "full.path": "true", "id.token.claim": "true",
                       "access.token.claim": "false", "userinfo.token.claim": "true"},
        }],
    })
    need(status, (201, 409), "create connect client", value)
    members = {}
    for person in cfg["people"]:
        # A complete, verified profile keeps Keycloak from asking for one after the password.
        status, _ = call("POST", f"{base}/users", tok, {
            "username": person["name"], "enabled": True, "firstName": "Synthetic", "lastName": person["name"],
            "email": f"{person['name']}@example.invalid", "emailVerified": True,
        })
        need(status, (201, 409), f"create user {person['name']}")
        status, found = call("GET", f"{base}/users?username={urllib.parse.quote(person['name'])}&exact=true", tok)
        need(status, (200,), f"find user {person['name']}")
        uid = found[0]["id"]
        status, _ = call("PUT", f"{base}/users/{uid}/reset-password", tok, {"type": "password", "value": person["password"], "temporary": False})
        need(status, (204,), f"set the password of {person['name']}")
        for path in person["groups"]:
            status, value = call("PUT", f"{base}/users/{uid}/groups/{groups[path]}", tok)
            need(status, (204,), f"put {person['name']} into {path}", value)
        members[person["name"]] = person["groups"]
    return {"ok": True, "groups": sorted(groups), "members": members}


if __name__ == "__main__":
    # `-` reads the argument from stdin, so a password never shows in a process list.
    op, arg = sys.argv[1], json.loads(sys.stdin.read() if sys.argv[2] == "-" else sys.argv[2])
    print(json.dumps({"setup": setup, "state": state, "people": people, "drop": drop}[op](arg), sort_keys=True))
