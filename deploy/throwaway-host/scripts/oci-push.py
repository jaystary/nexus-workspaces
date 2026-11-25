#!/usr/bin/env python3
# Feature: WS-INST-4
"""Stdlib-only OCI Distribution v2 pusher and distroless binary packager for throwaway hosts.

Supports three subcommands:
  1. `push-archive`: Verifies an OCI layout `.tar` archive (such as the handed-over
     `nexus_v2` `kernel.tar`), pushes every blob over verified HTTPS to an OCI Distribution v2
     registry, and asserts the registry returns the exact expected manifest digest.
  2. `package-binary`: Packages a Linux x86_64 dynamically linked Rust binary (`workspace-controller`
     or `key-stand-in`) into a deterministic, non-root (`65532:65532`) OCI image built on the
     pinned `gcr.io/distroless/cc-debian13:nonroot` base layers carried in the verified kernel OCI
     archive, and pushes it to the registry without requiring a Docker daemon.
  3. `push-chart`: Pushes a packaged Helm chart `.tgz` archive (such as `nexus-kernel-0.1.0.tgz`)
     as a standard CNCF OCI Helm chart artifact over verified HTTPS (`--ca-file`) and prints the
     exact immutable OCI manifest digest for Argo CD `oci://` pinning.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import http.client
import io
import json
from pathlib import Path
import socket
import ssl
import sys
import tarfile
import urllib.parse


class _LocalSNIHTTPSConnection(http.client.HTTPSConnection):
    """Connects to a local port-forward socket while verifying TLS SNI against the service FQDN."""

    def __init__(
        self,
        connect_host: str,
        connect_port: int,
        sni_host: str,
        context: ssl.SSLContext,
        timeout: int = 120,
    ) -> None:
        super().__init__(sni_host, connect_port, context=context, timeout=timeout)
        self._connect_host = connect_host
        self._connect_port = connect_port
        self._sni_host = sni_host

    def connect(self) -> None:
        sock = socket.create_connection((self._connect_host, self._connect_port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)


class RegistryClient:
    def __init__(
        self,
        connect_host: str,
        connect_port: int,
        sni_host: str,
        host_header: str,
        ca_file: Path,
    ) -> None:
        self._connect_host = connect_host
        self._connect_port = connect_port
        self._sni_host = sni_host
        self._host_header = host_header
        self._ctx = ssl.create_default_context(cafile=str(ca_file))

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes, str | None, str | None]:
        conn = _LocalSNIHTTPSConnection(
            self._connect_host, self._connect_port, self._sni_host, self._ctx
        )
        hdrs = {"Host": self._host_header}
        if headers:
            hdrs.update(headers)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            loc = resp.getheader("Location")
            digest_hdr = resp.getheader("Docker-Content-Digest")
            return resp.status, data, loc, digest_hdr
        finally:
            conn.close()

    def push_blob(self, repo: str, expected_digest: str, data: bytes) -> str:
        actual = "sha256:" + hashlib.sha256(data).hexdigest()
        if actual != expected_digest:
            raise RuntimeError(f"blob digest mismatch: {actual} != {expected_digest}")
        status, _, _, _ = self.request("HEAD", f"/v2/{repo}/blobs/{expected_digest}")
        if status == 200:
            return "exists"
        status, body, loc, _ = self.request("POST", f"/v2/{repo}/blobs/uploads/")
        if status != 202 or not loc:
            raise RuntimeError(f"POST blob upload init failed: HTTP {status}: {body!r}")
        parsed = urllib.parse.urlsplit(loc)
        enc_digest = urllib.parse.quote(expected_digest, safe=":")
        if parsed.query:
            put_path = f"{parsed.path}?{parsed.query}&digest={enc_digest}"
        else:
            put_path = f"{parsed.path}?digest={enc_digest}"
        status, body, _, _ = self.request(
            "PUT",
            put_path,
            body=data,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Length": str(len(data)),
            },
        )
        if status not in (200, 201):
            raise RuntimeError(f"PUT blob {expected_digest} failed: HTTP {status}: {body!r}")
        return "uploaded"

    def push_manifest(
        self, repo: str, reference: str, media_type: str, raw_bytes: bytes
    ) -> str:
        expected = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
        status, body, _, digest_hdr = self.request(
            "PUT",
            f"/v2/{repo}/manifests/{reference}",
            body=raw_bytes,
            headers={"Content-Type": media_type},
        )
        if status not in (200, 201):
            raise RuntimeError(f"PUT manifest {repo}:{reference} failed: HTTP {status}: {body!r}")
        if digest_hdr != expected:
            raise RuntimeError(
                f"registry returned manifest digest {digest_hdr!r} != computed {expected!r}"
            )
        return expected


def _read_member(tf: tarfile.TarFile, name: str) -> bytes:
    member = tf.extractfile(name)
    if member is None:
        raise RuntimeError(f"missing archive member: {name}")
    return member.read()


def cmd_push_archive(client: RegistryClient, args: argparse.Namespace) -> None:
    with tarfile.open(args.archive, "r") as tf:
        idx = json.loads(_read_member(tf, "index.json"))
        manifests = idx.get("manifests") or []
        if not manifests:
            raise RuntimeError("index.json contains no manifests")
        top = manifests[0]
        top_digest = top["digest"]
        if args.expected_digest and top_digest != args.expected_digest:
            raise RuntimeError(
                f"archive digest {top_digest} does not match expected {args.expected_digest}"
            )
        top_bytes = _read_member(tf, f"blobs/sha256/{top_digest.split(':', 1)[1]}")
        actual_top = "sha256:" + hashlib.sha256(top_bytes).hexdigest()
        if actual_top != top_digest:
            raise RuntimeError(
                f"archive manifest digest mismatch: computed {actual_top} != index {top_digest}"
            )
        top_obj = json.loads(top_bytes)

        # Support both single-platform OCI manifests and multi-platform OCI indexes.
        if "manifests" in top_obj:
            for desc in top_obj["manifests"]:
                child_digest = desc["digest"]
                child_bytes = _read_member(tf, f"blobs/sha256/{child_digest.split(':', 1)[1]}")
                actual_child = "sha256:" + hashlib.sha256(child_bytes).hexdigest()
                if actual_child != child_digest:
                    raise RuntimeError(
                        f"archive child manifest digest mismatch: {actual_child} != {child_digest}"
                    )
                child_man = json.loads(child_bytes)
                for blob_desc in [child_man["config"]] + list(child_man.get("layers", [])):
                    bd = blob_desc["digest"]
                    client.push_blob(
                        args.repo, bd, _read_member(tf, f"blobs/sha256/{bd.split(':', 1)[1]}")
                    )
                client.push_manifest(args.repo, child_digest, desc["mediaType"], child_bytes)
            pushed = client.push_manifest(args.repo, args.tag, top["mediaType"], top_bytes)
        else:
            for blob_desc in [top_obj["config"]] + list(top_obj.get("layers", [])):
                bd = blob_desc["digest"]
                client.push_blob(
                    args.repo, bd, _read_member(tf, f"blobs/sha256/{bd.split(':', 1)[1]}")
                )
            pushed = client.push_manifest(args.repo, args.tag, top["mediaType"], top_bytes)

    if args.expected_digest and pushed != args.expected_digest:
        raise RuntimeError(f"pushed digest {pushed} != expected {args.expected_digest}")
    print(pushed)


def _build_binary_layer(bin_path: Path, dest_path: str) -> tuple[str, str, bytes]:
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.PAX_FORMAT) as tf:
        parts = Path(dest_path.lstrip("/")).parts
        for idx in range(1, len(parts)):
            dpath = "/".join(parts[:idx])
            ti = tarfile.TarInfo(dpath)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o755
            ti.uid = 0
            ti.gid = 0
            ti.mtime = 0
            tf.addfile(ti)
        data = bin_path.read_bytes()
        ti = tarfile.TarInfo(dest_path.lstrip("/"))
        ti.size = len(data)
        ti.mode = 0o755
        ti.uid = 0
        ti.gid = 0
        ti.mtime = 0
        tf.addfile(ti, io.BytesIO(data))
    tar_bytes = raw_tar.getvalue()
    diff_id = "sha256:" + hashlib.sha256(tar_bytes).hexdigest()
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=6, mtime=0) as gz:
        gz.write(tar_bytes)
    gz_bytes = gz_buf.getvalue()
    gz_digest = "sha256:" + hashlib.sha256(gz_bytes).hexdigest()
    return diff_id, gz_digest, gz_bytes


def cmd_package_binary(client: RegistryClient, args: argparse.Namespace) -> None:
    bin_path = Path(args.binary)
    if args.expected_bin_sha256:
        actual_sha = hashlib.sha256(bin_path.read_bytes()).hexdigest()
        if actual_sha != args.expected_bin_sha256:
            raise RuntimeError(
                f"binary SHA-256 mismatch for {bin_path}: {actual_sha} != {args.expected_bin_sha256}"
            )

    with tarfile.open(args.base_archive, "r") as tf:
        idx = json.loads(_read_member(tf, "index.json"))
        base_desc = idx["manifests"][0]
        base_bytes = _read_member(tf, f"blobs/sha256/{base_desc['digest'].split(':', 1)[1]}")
        base_obj = json.loads(base_bytes)
        if "manifests" in base_obj:
            arch_matches = [
                m
                for m in base_obj["manifests"]
                if (m.get("platform") or {}).get("architecture") == args.arch
                and (m.get("platform") or {}).get("os") == "linux"
            ]
            if not arch_matches:
                raise RuntimeError(f"base archive index has no linux/{args.arch} manifest")
            base_bytes = _read_member(tf, f"blobs/sha256/{arch_matches[0]['digest'].split(':', 1)[1]}")
            base_obj = json.loads(base_bytes)

        cfg_bytes_base = _read_member(
            tf, f"blobs/sha256/{base_obj['config']['digest'].split(':', 1)[1]}"
        )
        base_cfg = json.loads(cfg_bytes_base)
        raw_layers = base_obj.get("layers") or []
        raw_diff_ids = (base_cfg.get("rootfs") or {}).get("diff_ids") or []
        if len(raw_layers) < 2 or len(raw_layers) != len(raw_diff_ids):
            raise RuntimeError(
                f"base archive must have >= 2 matching layers/diff_ids to replace app layer (got {len(raw_layers)}/{len(raw_diff_ids)})"
            )
        base_layers = raw_layers[:-1]
        base_diff_ids = raw_diff_ids[:-1]
        raw_history = list(base_cfg.get("history", []))
        # Drop trailing non-empty layer history entry corresponding to the replaced application layer.
        for idx in range(len(raw_history) - 1, -1, -1):
            if not raw_history[idx].get("empty_layer", False):
                del raw_history[idx]
                break
        base_history = raw_history
        for layer in base_layers:
            ld = layer["digest"]
            client.push_blob(
                args.repo, ld, _read_member(tf, f"blobs/sha256/{ld.split(':', 1)[1]}")
            )

    diff_id, gz_digest, gz_bytes = _build_binary_layer(bin_path, args.dest)
    client.push_blob(args.repo, gz_digest, gz_bytes)

    created_ts = "1970-01-01T00:00:00Z"
    img_cfg: dict[str, object] = {
        "architecture": args.arch,
        "os": "linux",
        "created": created_ts,
        "config": {
            "User": "65532:65532",
            "Env": base_cfg.get("config", {}).get(
                "Env",
                ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
            ),
            "Entrypoint": [args.dest],
            "WorkingDir": "/",
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": base_diff_ids + [diff_id],
        },
        "history": base_history
        + [{"created": created_ts, "created_by": f"COPY {args.dest}"}],
    }
    if args.cmd:
        assert isinstance(img_cfg["config"], dict)
        img_cfg["config"]["Cmd"] = args.cmd

    cfg_bytes = json.dumps(img_cfg, separators=(",", ":"), sort_keys=True).encode("utf-8")
    cfg_digest = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
    client.push_blob(args.repo, cfg_digest, cfg_bytes)

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_digest,
            "size": len(cfg_bytes),
        },
        "layers": list(base_layers)
        + [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": gz_digest,
                "size": len(gz_bytes),
            }
        ],
    }
    man_bytes = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
    pushed = client.push_manifest(
        args.repo, args.tag, "application/vnd.oci.image.manifest.v1+json", man_bytes
    )
    print(pushed)


def _canonicalize_chart_tgz(tgz_bytes: bytes, archive_path: Path) -> tuple[bytes, dict[str, Any]]:
    """Re-packs a Helm chart .tgz deterministically (sorted paths, mtime=0, uid/gid=0) and parses Chart.yaml."""
    import yaml  # noqa: PLC0415

    entries: list[tuple[tarfile.TarInfo, bytes]] = []
    chart_meta: dict[str, Any] | None = None
    chart_yaml_count = 0
    with tarfile.open(fileobj=io.BytesIO(tgz_bytes), mode="r:gz") as src:
        members = sorted(src.getmembers(), key=lambda m: m.name)
        for m in members:
            if m.name.startswith("/") or ".." in Path(m.name).parts:
                raise RuntimeError(f"unsafe tar entry {m.name!r} in chart archive {archive_path}")
            if m.issym() or m.islnk() or m.isdev():
                raise RuntimeError(f"unsupported special tar entry {m.name!r} in chart archive {archive_path}")
            if not (m.isfile() or m.isdir()):
                continue
            payload = b""
            if m.isfile():
                extracted = src.extractfile(m)
                if extracted is None:
                    raise RuntimeError(f"failed to read {m.name!r} from {archive_path}")
                payload = extracted.read()
                parts = Path(m.name).parts
                if len(parts) == 2 and parts[1] == "Chart.yaml":
                    chart_yaml_count += 1
                    parsed = yaml.safe_load(payload.decode("utf-8"))
                    if not isinstance(parsed, dict):
                        raise RuntimeError("Chart.yaml must be a YAML mapping")
                    chart_meta = parsed
            ti = tarfile.TarInfo(name=m.name)
            ti.type = tarfile.DIRTYPE if m.isdir() else tarfile.REGTYPE
            ti.size = 0 if m.isdir() else len(payload)
            ti.mode = 0o755 if m.isdir() else (0o755 if (m.mode & 0o111) else 0o644)
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            entries.append((ti, payload))

    if chart_yaml_count != 1 or chart_meta is None:
        raise RuntimeError(
            f"chart archive {archive_path} must contain exactly one <chart>/Chart.yaml (found {chart_yaml_count})"
        )

    out_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out_buf, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as dst:
            for ti, payload in entries:
                dst.addfile(ti, io.BytesIO(payload) if ti.isfile() else None)
    return out_buf.getvalue(), chart_meta


def cmd_push_chart(client: RegistryClient, args: argparse.Namespace) -> None:
    archive_path = Path(args.archive)
    canon_tgz, chart_meta = _canonicalize_chart_tgz(archive_path.read_bytes(), archive_path)
    chart_name = str(chart_meta.get("name") or "").strip()
    chart_version = str(chart_meta.get("version") or "").strip()
    if not chart_name or not chart_version:
        raise RuntimeError("Chart.yaml must declare non-empty name and version")
    repo_basename = args.repo.rstrip("/").rsplit("/", 1)[-1]
    if repo_basename != chart_name:
        raise RuntimeError(
            f"OCI repo basename {repo_basename!r} must equal Chart.yaml name {chart_name!r} "
            "(Argo CD OCI Helm extraction requires matching chart directory name)"
        )

    cfg_bytes = json.dumps(chart_meta, separators=(",", ":"), sort_keys=True).encode("utf-8")
    cfg_digest = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
    layer_digest = "sha256:" + hashlib.sha256(canon_tgz).hexdigest()
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.cncf.helm.config.v1+json",
            "digest": cfg_digest,
            "size": len(cfg_bytes),
        },
        "layers": [
            {
                "mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
                "digest": layer_digest,
                "size": len(canon_tgz),
            }
        ],
    }
    man_bytes = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
    computed_digest = "sha256:" + hashlib.sha256(man_bytes).hexdigest()
    if args.expected_digest and computed_digest != args.expected_digest:
        raise RuntimeError(
            f"chart manifest digest {computed_digest} != expected {args.expected_digest} (aborted before upload)"
        )

    client.push_blob(args.repo, cfg_digest, cfg_bytes)
    client.push_blob(args.repo, layer_digest, canon_tgz)
    tag = args.tag or chart_version
    pushed = client.push_manifest(
        args.repo, tag, "application/vnd.oci.image.manifest.v1+json", man_bytes
    )
    if pushed != computed_digest:
        raise RuntimeError(f"registry returned chart digest {pushed} != computed {computed_digest}")
    print(pushed)


def main() -> int:
    parser = argparse.ArgumentParser(description="Push OCI images to throwaway oci-registry.")
    parser.add_argument("--connect-host", default="127.0.0.1")
    parser.add_argument("--connect-port", type=int, default=15000)
    parser.add_argument("--sni-host", default="oci-registry.registry-sys.svc.cluster.local")
    parser.add_argument("--host-header", default="oci-registry.registry-sys.svc.cluster.local:5000")
    parser.add_argument("--ca-file", required=True, type=Path)

    sub = parser.add_subparsers(dest="subcmd", required=True)

    p_arch = sub.add_parser("push-archive")
    p_arch.add_argument("--archive", required=True, type=Path)
    p_arch.add_argument("--repo", required=True)
    p_arch.add_argument("--tag", required=True)
    p_arch.add_argument("--expected-digest", default="")

    p_bin = sub.add_parser("package-binary")
    p_bin.add_argument("--base-archive", required=True, type=Path)
    p_bin.add_argument("--binary", required=True, type=Path)
    p_bin.add_argument("--dest", required=True)
    p_bin.add_argument("--repo", required=True)
    p_bin.add_argument("--tag", required=True)
    p_bin.add_argument("--cmd", action="append", default=[])
    p_bin.add_argument("--arch", default="amd64")
    p_bin.add_argument("--expected-bin-sha256", default="")

    p_chart = sub.add_parser("push-chart")
    p_chart.add_argument("--archive", required=True, type=Path)
    p_chart.add_argument("--repo", required=True)
    p_chart.add_argument("--tag", default="")
    p_chart.add_argument("--expected-digest", default="")

    args = parser.parse_args()
    client = RegistryClient(
        connect_host=args.connect_host,
        connect_port=args.connect_port,
        sni_host=args.sni_host,
        host_header=args.host_header,
        ca_file=args.ca_file,
    )
    if args.subcmd == "push-archive":
        cmd_push_archive(client, args)
    elif args.subcmd == "package-binary":
        cmd_package_binary(client, args)
    elif args.subcmd == "push-chart":
        cmd_push_chart(client, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
