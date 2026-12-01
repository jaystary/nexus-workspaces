# Feature: WS0b, WS-INST-1, WS-INST-3, WS-INST-4, WS-ONT-1, WS-UX-4e. Offline verification entry points for local work and CI.
.PHONY: pre-ci check-rules check-tests check-ontology python-deps-install ontology-deps-install check-helm check-rust deny deny-install helm-install verify-kernel-live verify-identity-live verify-git-jwt-live probe-identity-host probe-terminal probe-desktop e2e-sandbox kani-install kani-proofs controller-image-install controller-image terminal-workbench-image desktop-workbench-image harness-workbench-image harness-codex-image throwaway-base-up throwaway-base-down throwaway-core-up throwaway-core-down throwaway-snapshots-up throwaway-snapshots-down throwaway-gateway-up throwaway-gateway-down throwaway-acceptance-up throwaway-acceptance-down

export DENY_VERSION = 0.20.2
DENY_SHA256_X86_64 = 9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f
DENY_SHA256_AARCH64 = 995c82be0defc7a025cae49a2aa2644ce8245c9a3318fc4103907c6a285e8c7d
DENY_INSTALL_DIR ?= $(HOME)/.cargo/bin
export HELM_VERSION = 3.22.1
HELM_SHA256_X86_64 = 896cf63684a42a723d61c980369d6e588330927deb13676ca0d85006dd6da0ea
HELM_SHA256_AARCH64 = 4c29e286b279d170fa048ddfc3e4e83dcd069ca9c52102766ba672d7149e694d
HELM_INSTALL_DIR ?= $(HOME)/.local/bin
PYTHON_DEPS_DIR ?= .python-deps
PYTHON_DEPS_PYTHONPATH ?=
ONTOLOGY_DEPS_DIR ?= .ontology-deps
ONTOLOGY_PYTHONPATH ?=
ONTOLOGY_PIP_WHEEL = https://files.pythonhosted.org/packages/69/00/5ac7aa77688ec4d34148b423d34dc0c9bc4febe0d872a9a1ad9860b2f6f1/pip-26.0-py3-none-any.whl
ONTOLOGY_PIP_SHA256 = 98436feffb9e31bc9339cf369fd55d3331b1580b6a6f1173bacacddcf9c34754
PYTHON_DEPS_KEY_PY = import hashlib, pathlib, sys; h = hashlib.sha256(); h.update(pathlib.Path("tools/requirements.txt").read_bytes()); h.update(b"$(ONTOLOGY_PIP_SHA256)"); h.update(sys.version.encode("utf-8")); print(h.hexdigest())
PYTHON_DEPS_VERIFY_PY = import importlib.metadata as m, pathlib, re, sys, cryptography, jsonschema, yaml; raw_paths = [p for p in sys.argv[1].split(":") if p]; resolved_paths = [pathlib.Path(p).resolve() for p in raw_paths]; found = {re.sub(r"[-_.]+", "-", d.metadata["Name"]).lower(): d.version for d in m.distributions(path=raw_paths)}; text = re.sub(r"\\\r?\n", " ", pathlib.Path("tools/requirements.txt").read_text(encoding="utf-8")); req = {}; [req.setdefault(re.sub(r"[-_.]+", "-", k.group(1)).lower(), k.group(2)) for line in text.splitlines() if (k := re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9._+-]+)\s+--hash=sha256:[0-9a-f]{64}", line.strip()))]; bad = [(k, v, found.get(k)) for k, v in sorted(req.items()) if found.get(k) != v]; sys.exit(f"error: Python validation dependency pin mismatch in {sys.argv[1]}: {bad}; run `make python-deps-install`") if (not req or bad) else None; bad_origin = [(mod.__name__, mod.__file__) for mod in (cryptography, jsonschema, yaml) if not mod.__file__ or not any(pathlib.Path(mod.__file__).resolve().is_relative_to(rp) for rp in resolved_paths)]; sys.exit(0 if (not bad_origin and hasattr(jsonschema, "Draft202012Validator")) else f"error: Python validation imports resolved outside pinned PYTHONPATH {sys.argv[1]}: {bad_origin}")
RESOLVE_PYTHON_DEPS = py_extra="$(PYTHON_DEPS_PYTHONPATH)"; \
	if [ -n "$$py_extra" ]; then \
		PYTHONPATH="$$py_extra" python3 -c '$(PYTHON_DEPS_VERIFY_PY)' "$$py_extra"; \
	else \
		py_deps_dir="$(PYTHON_DEPS_DIR)"; \
		case "$$py_deps_dir" in \
			""|"/"|"."|".."|*[[:space:]]*) printf 'error: unsafe PYTHON_DEPS_DIR: %s\n' "$$py_deps_dir" >&2; exit 2 ;; \
		esac; \
		case "/$$py_deps_dir/" in \
			*/../*) printf 'error: PYTHON_DEPS_DIR must not contain .. segments: %s\n' "$$py_deps_dir" >&2; exit 2 ;; \
		esac; \
		case "$$py_deps_dir" in \
			/*) abs_py_deps_dir="$$py_deps_dir" ;; \
			*) abs_py_deps_dir="$(CURDIR)/$$py_deps_dir" ;; \
		esac; \
		if [ -d "$$abs_py_deps_dir/site" ]; then \
			py_key=$$(python3 -c '$(PYTHON_DEPS_KEY_PY)'); \
			if [ ! -f "$$abs_py_deps_dir/installed-$$py_key" ]; then \
				printf 'error: pinned Python validation dependencies in %s are stale for %s; run `make python-deps-install`\n' "$(PYTHON_DEPS_DIR)" "$$(python3 -VV)" >&2; \
				exit 1; \
			fi; \
			py_extra="$$abs_py_deps_dir/site"; \
		fi; \
	fi
export KANI_VERSION = 0.68.0
KANI_SHA256_X86_64 = 32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3
KANI_SHA256_AARCH64 = 0042d2688bf1550270def4a79c96aaeea138631818cb4ab5480120f2d51a942c
export BUILDX_VERSION = 0.39.0
export BUILDX_DIR ?= $(HOME)/.local/share/nexus-tools/docker
export BUILDKIT_IMAGE = docker.io/moby/buildkit:v0.35.0@sha256:aa632b921ef07411d2cb77292cd34213d4f7b384001d6fceef1e1f25bf9752bb
CARGO_DENY_FLAGS ?=
# Per-harness Kani verification timeout in seconds *(Vorschlag)*.
KANI_TIMEOUT ?= 300
CONTROLLER_IMAGE_OUT ?= controller/target/workspace-controller.oci.tar
export CONTROLLER_IMAGE_OUT
KERNEL_LIVE_TEST = live_kernel_node_gate_end_to_end
IDENTITY_LIVE_TESTS = keycloak_live_registers_rotates_removes_and_refuses_foreign_assertions keycloak_live_ux1a_mcp_oauth_trust_tiers_scopes_roles_and_channel_isolation

pre-ci: check-rules check-tests check-ontology check-helm check-rust deny

check-rules:
	@set -eu; \
	$(RESOLVE_PYTHON_DEPS); \
	if [ -n "$$py_extra" ]; then \
		export PYTHONPATH="$$py_extra$${PYTHONPATH:+:$$PYTHONPATH}"; \
	fi; \
	python3 tools/check-rules/check_rules.py; \
	python3 -m unittest discover -s tools/check-rules -p 'test_*.py' -v

check-tests:
	@set -eu; \
	$(RESOLVE_PYTHON_DEPS); \
	if [ -n "$$py_extra" ]; then \
		export PYTHONPATH="$$py_extra$${PYTHONPATH:+:$$PYTHONPATH}"; \
	fi; \
	found=0; \
	for dir in schemas/tests charts/tests harness/tests; do \
		if [ -d "$$dir" ]; then \
			if find "$$dir" -type f -name 'test_*.py' | grep -q .; then \
				found=1; \
				python3 -m unittest discover -s "$$dir" -p 'test_*.py' -v; \
			fi; \
			if find "$$dir" -type f -name '*_test.py' | grep -q .; then \
				found=1; \
				python3 -m unittest discover -s "$$dir" -p '*_test.py' -v; \
			fi; \
		fi; \
	done; \
	if [ "$$found" -eq 0 ]; then \
		printf 'Notice: no schema/chart/harness test suites present yet; skipping.\n'; \
	fi

# Installs hash-pinned Python validation and offline test packages (`tools/requirements.txt`:
# PyYAML, jsonschema, and cryptography) using the SHA-256-verified pip 26.0 wheel (aligned with
# nexus-enterprise/Makefile). Keyed on full `sys.version` so interpreter switches rebuild cleanly.
python-deps-install:
	@set -eu; \
	deps_dir="$(PYTHON_DEPS_DIR)"; \
	case "$$deps_dir" in \
		""|"/"|"."|".."|*[[:space:]]*) printf 'error: unsafe PYTHON_DEPS_DIR: %s\n' "$$deps_dir" >&2; exit 2 ;; \
	esac; \
	case "/$$deps_dir/" in \
		*/../*) printf 'error: PYTHON_DEPS_DIR must not contain .. segments: %s\n' "$$deps_dir" >&2; exit 2 ;; \
	esac; \
	case "$$deps_dir" in \
		/*) abs_deps_dir="$$deps_dir" ;; \
		*) abs_deps_dir="$(CURDIR)/$$deps_dir" ;; \
	esac; \
	key=$$(python3 -c '$(PYTHON_DEPS_KEY_PY)'); \
	stamp="$$abs_deps_dir/installed-$$key"; \
	site_dir="$$abs_deps_dir/site"; \
	if [ -f "$$stamp" ] && [ -d "$$site_dir" ]; then \
		if PYTHONPATH="$$site_dir" python3 -c '$(PYTHON_DEPS_VERIFY_PY)' "$$site_dir" >/dev/null 2>&1; then \
			exit 0; \
		fi; \
	fi; \
	mkdir -p "$$abs_deps_dir"; \
	rm -rf "$$site_dir" "$$abs_deps_dir/pip.whl" "$$abs_deps_dir"/installed-*; \
	curl -fsSL -o "$$abs_deps_dir/pip.whl" "$(ONTOLOGY_PIP_WHEEL)"; \
	python3 -c 'import hashlib, pathlib, sys; got = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest(); sys.exit(0 if got == sys.argv[2] else f"pip.whl sha256 mismatch: {got}")' "$$abs_deps_dir/pip.whl" "$(ONTOLOGY_PIP_SHA256)"; \
	PIP_CONFIG_FILE=/dev/null python3 "$$abs_deps_dir/pip.whl/pip" install --isolated -q --no-cache-dir --disable-pip-version-check --require-hashes --only-binary :all: --target "$$site_dir" -r tools/requirements.txt; \
	touch "$$stamp"

# Installs hash-pinned pure-Python RDF 1.1 / SHACL 1.0 validation packages (`ontology/requirements.txt`)
# using the SHA-256-verified pip 26.0 wheel (matching nexus-enterprise/Makefile).
ontology-deps-install:
	@set -eu; \
	deps_dir="$(ONTOLOGY_DEPS_DIR)"; \
	case "$$deps_dir" in \
		""|"/"|"."|".."|*[[:space:]]*) printf 'error: unsafe ONTOLOGY_DEPS_DIR: %s\n' "$$deps_dir" >&2; exit 2 ;; \
	esac; \
	case "/$$deps_dir/" in \
		*/../*) printf 'error: ONTOLOGY_DEPS_DIR must not contain .. segments: %s\n' "$$deps_dir" >&2; exit 2 ;; \
	esac; \
	case "$$deps_dir" in \
		/*) abs_deps_dir="$$deps_dir" ;; \
		*) abs_deps_dir="$(CURDIR)/$$deps_dir" ;; \
	esac; \
	key=$$(python3 -c 'import hashlib, pathlib; h = hashlib.sha256(); h.update(pathlib.Path("ontology/requirements.txt").read_bytes()); h.update(b"$(ONTOLOGY_PIP_SHA256)"); print(h.hexdigest())'); \
	stamp="$$abs_deps_dir/installed-$$key"; \
	site_dir="$$abs_deps_dir/site"; \
	if [ -f "$$stamp" ] && [ -d "$$site_dir" ]; then \
		if PYTHONPATH="$$site_dir" python3 -c 'import importlib.metadata as m, pathlib, re, sys, rdflib, pyshacl; site = pathlib.Path(sys.argv[1]).resolve(); found = {d.metadata["Name"].lower(): d.version for d in m.distributions(path=[str(site)])}; req = {}; [req.setdefault(k.group(1).lower(), k.group(2)) for line in pathlib.Path("ontology/requirements.txt").read_text(encoding="utf-8").splitlines() if (k := re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9._+-]+)\s+--hash=sha256:[0-9a-f]{64}$$", line.strip()))]; bad = [(k, v, found.get(k)) for k, v in sorted(req.items()) if found.get(k) != v]; origins_ok = all(pathlib.Path(mod.__file__).resolve().is_relative_to(site) for mod in (rdflib, pyshacl)); sys.exit(0 if (req and not bad and origins_ok) else 1)' "$$site_dir" >/dev/null 2>&1; then \
			exit 0; \
		fi; \
	fi; \
	mkdir -p "$$abs_deps_dir"; \
	rm -rf "$$site_dir" "$$abs_deps_dir/pip.whl" "$$abs_deps_dir"/installed-*; \
	curl -fsSL -o "$$abs_deps_dir/pip.whl" "$(ONTOLOGY_PIP_WHEEL)"; \
	python3 -c 'import hashlib, pathlib, sys; got = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest(); sys.exit(0 if got == sys.argv[2] else f"pip.whl sha256 mismatch: {got}")' "$$abs_deps_dir/pip.whl" "$(ONTOLOGY_PIP_SHA256)"; \
	PIP_CONFIG_FILE=/dev/null python3 "$$abs_deps_dir/pip.whl/pip" install --isolated -q --no-cache-dir --disable-pip-version-check --require-hashes --only-binary :all: --target "$$site_dir" -r ontology/requirements.txt; \
	touch "$$stamp"

# Feature: WS-ONT-1. Strictly offline Tier-2 Platform Ontology & four-tier contract verification.
# Never invokes network installs; run `make ontology-deps-install` once to populate $(ONTOLOGY_DEPS_DIR).
check-ontology:
	@set -eu; \
	extra_py="$(ONTOLOGY_PYTHONPATH)"; \
	if [ -z "$$extra_py" ]; then \
		deps_dir="$(ONTOLOGY_DEPS_DIR)"; \
		case "$$deps_dir" in \
			""|"/"|"."|".."|*[[:space:]]*) printf 'error: unsafe ONTOLOGY_DEPS_DIR: %s\n' "$$deps_dir" >&2; exit 2 ;; \
		esac; \
		case "/$$deps_dir/" in \
			*/../*) printf 'error: ONTOLOGY_DEPS_DIR must not contain .. segments: %s\n' "$$deps_dir" >&2; exit 2 ;; \
		esac; \
		case "$$deps_dir" in \
			/*) abs_deps_dir="$$deps_dir" ;; \
			*) abs_deps_dir="$(CURDIR)/$$deps_dir" ;; \
		esac; \
		key=$$(python3 -c 'import hashlib, pathlib; h = hashlib.sha256(); h.update(pathlib.Path("ontology/requirements.txt").read_bytes()); h.update(b"$(ONTOLOGY_PIP_SHA256)"); print(h.hexdigest())'); \
		stamp="$$abs_deps_dir/installed-$$key"; \
		site_dir="$$abs_deps_dir/site"; \
		if [ ! -f "$$stamp" ] || [ ! -d "$$site_dir" ]; then \
			printf 'error: pinned ontology dependencies missing or stale in %s; run `make ontology-deps-install` first\n' "$(ONTOLOGY_DEPS_DIR)" >&2; \
			exit 1; \
		fi; \
		extra_py="$$site_dir"; \
	fi; \
	PYTHONPATH="$$extra_py" python3 -c 'import importlib.metadata as m, pathlib, re, sys, rdflib, pyshacl; raw_paths = [p for p in sys.argv[1].split(":") if p]; resolved_paths = [pathlib.Path(p).resolve() for p in raw_paths]; found = {d.metadata["Name"].lower(): d.version for d in m.distributions(path=raw_paths)}; req = {}; [req.setdefault(k.group(1).lower(), k.group(2)) for line in pathlib.Path("ontology/requirements.txt").read_text(encoding="utf-8").splitlines() if (k := re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9._+-]+)\s+--hash=sha256:[0-9a-f]{64}$$", line.strip()))]; bad = [(k, v, found.get(k)) for k, v in sorted(req.items()) if found.get(k) != v]; sys.exit(f"error: ontology dependency pin mismatch in {sys.argv[1]}: {bad}; run `make ontology-deps-install`") if (not req or bad) else None; bad_origin = [(mod.__name__, mod.__file__) for mod in (rdflib, pyshacl) if not mod.__file__ or not any(pathlib.Path(mod.__file__).resolve().is_relative_to(rp) for rp in resolved_paths)]; sys.exit(0 if not bad_origin else f"error: ontology imports resolved outside pinned PYTHONPATH {sys.argv[1]}: {bad_origin}")' "$$extra_py"; \
	$(RESOLVE_PYTHON_DEPS); \
	full_py="$$extra_py$${py_extra:+:$$py_extra}"; \
	PYTHONPATH="$$full_py" python3 ontology/validate.py; \
	PYTHONPATH="$$full_py" python3 -m unittest discover -s ontology/tests -p 'test_*.py' -v

check-helm:
	@set -eu; \
	charts=""; \
	if [ -d charts ]; then \
		charts=$$(find charts -mindepth 2 -maxdepth 2 -name Chart.yaml | sort); \
	fi; \
	if [ -z "$$charts" ]; then \
		printf 'Notice: no charts/*/Chart.yaml present yet; skipping helm lint and template.\n'; \
	else \
		command -v helm >/dev/null 2>&1 || { printf 'error: charts exist but helm is not installed\n' >&2; exit 1; }; \
		printf '%s\n' "$$charts" | while IFS= read -r chart_file; do \
			[ -n "$$chart_file" ] || continue; \
			chart_dir=$$(dirname "$$chart_file"); \
			ci_files=""; \
			if [ -d "$$chart_dir/ci" ]; then \
				ci_files=$$(find "$$chart_dir/ci" -maxdepth 1 -type f -name '*-values.yaml' | sort); \
			fi; \
			if [ -n "$$ci_files" ]; then \
				printf '%s\n' "$$ci_files" | while IFS= read -r vf; do \
					[ -n "$$vf" ] || continue; \
					helm lint "$$chart_dir" -f "$$vf"; \
					helm template pre-ci-check "$$chart_dir" -f "$$vf" >/dev/null; \
				done; \
			else \
				helm lint "$$chart_dir"; \
				helm template pre-ci-check "$$chart_dir" >/dev/null; \
			fi; \
		done; \
	fi

check-rust:
	@set -eu; \
	$(RESOLVE_PYTHON_DEPS); \
	if [ -n "$$py_extra" ]; then \
		export PYTHONPATH="$$py_extra$${PYTHONPATH:+:$$PYTHONPATH}"; \
	fi; \
	cargo fmt --manifest-path controller/Cargo.toml --all --check; \
	CLIPPY_CONF_DIR="$(CURDIR)/controller" cargo clippy --manifest-path controller/Cargo.toml --workspace --all-targets --all-features --locked -- -D warnings; \
	cargo test --manifest-path controller/Cargo.toml --workspace --all-features --locked

# Live binary integration verification of ALL 5 controller kernel calls (`gate`, `usage-append`,
# `stream-open`, `stream-quiesce`, `stream-resume`) over real TLS 1.3 SPIFFE X.509-SVID mTLS
# against handed-over `nexus_v2` binaries pinned in `fixtures/kernel-contract/kernel-pin.json` (defaults to `/opt/nexus-kernel/<pinned_commit>`
# when present, or explicit `KERNEL_HANDOVER_DIR` / `NEXUS_LIVE_*` paths; kept outside `pre-ci` so
# `pre-ci` stays strictly offline per AGENTS.md; verifies all binary and `openapi.json` SHA-256
# digests against `fixtures/kernel-contract/kernel-pin.json` fail-closed before execution).
KERNEL_HANDOVER_DIR ?=
export KERNEL_HANDOVER_DIR
verify-kernel-live:
	@set -eu; \
	hdir="$${KERNEL_HANDOVER_DIR:-}"; \
	if [ -n "$$hdir" ] && [ ! -d "$$hdir" ]; then \
		printf 'error: KERNEL_HANDOVER_DIR does not exist: %s\n' "$$hdir" >&2; \
		exit 1; \
	fi; \
	if [ -z "$$hdir" ] && [ -z "$${NEXUS_LIVE_KERNEL_NODE_BIN:-}" ] && [ -z "$${NEXUS_LIVE_KEY_STAND_IN_BIN:-}" ]; then \
		candidate=$$(python3 -c 'import json, pathlib; p = json.loads(pathlib.Path("fixtures/kernel-contract/kernel-pin.json").read_text(encoding="utf-8")); print(pathlib.Path((p.get("binaries") or {}).get("handover_root", "/opt/nexus-kernel")) / p["commit"])'); \
		if [ -d "$$candidate" ]; then \
			hdir="$$candidate"; \
		fi; \
	fi; \
	if [ -n "$$hdir" ]; then \
		export KERNEL_HANDOVER_DIR="$$hdir"; \
		export NEXUS_LIVE_KERNEL_NODE_BIN="$${NEXUS_LIVE_KERNEL_NODE_BIN:-$$hdir/kernel-node}"; \
		export NEXUS_LIVE_KERNEL_WORKER_BIN="$${NEXUS_LIVE_KERNEL_WORKER_BIN:-$$hdir/kernel-worker}"; \
		export NEXUS_LIVE_KEY_STAND_IN_BIN="$${NEXUS_LIVE_KEY_STAND_IN_BIN:-$$hdir/key-stand-in}"; \
		export NEXUS_LIVE_DECL_BIN="$${NEXUS_LIVE_DECL_BIN:-$$hdir/decl}"; \
		export NEXUS_V2_OPENAPI_JSON="$${NEXUS_V2_OPENAPI_JSON:-$$hdir/openapi.json}"; \
	fi; \
	if [ -z "$${NEXUS_LIVE_KERNEL_NODE_BIN:-}" ] || [ -z "$${NEXUS_LIVE_KEY_STAND_IN_BIN:-}" ]; then \
		printf 'error: set KERNEL_HANDOVER_DIR (or NEXUS_LIVE_KERNEL_NODE_BIN and NEXUS_LIVE_KEY_STAND_IN_BIN)\n' >&2; \
		exit 1; \
	fi; \
	if ! cargo test --manifest-path controller/Cargo.toml --locked -p workspace-controller --test kernel_wire_contract -- --ignored --exact --list $(KERNEL_LIVE_TEST) | grep -qx '$(KERNEL_LIVE_TEST): test'; then \
		printf 'error: live test %s not found\n' '$(KERNEL_LIVE_TEST)' >&2; \
		exit 1; \
	fi; \
	cargo test --manifest-path controller/Cargo.toml --locked -p workspace-controller --test kernel_wire_contract -- --ignored --exact --nocapture $(KERNEL_LIVE_TEST)

# Live identity proof (Issue #17, U5): the Keycloak image pinned in deps.txt runs in a throwaway
# loopback container that is removed on every exit, driven by the ignored `keycloak_live_*` test
# (outside pre-ci). Startup wait of 120 s *(Vorschlag)*. Without a working container runtime the
# target fails with exit code 1 (E2E_REQUIRE_CONTAINER_RUNTIME=1, the default of this Makefile); with
# E2E_REQUIRE_CONTAINER_RUNTIME=0 it is SKIPPED with exit code 77 (the automake skip code, never a pass).
verify-identity-live:
	@set -eu; \
	if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then \
		if [ "$${E2E_REQUIRE_CONTAINER_RUNTIME:-0}" = 1 ]; then \
			printf 'error: verify-identity-live needs a running container runtime (docker) and E2E_REQUIRE_CONTAINER_RUNTIME=1\n' >&2; \
			exit 1; \
		fi; \
		printf 'SKIPPED: verify-identity-live needs a running container runtime (docker); none found.\n' >&2; \
		exit 77; \
	fi; \
	image=$$(awk -F ' [|] ' '$$1 == "image" && $$2 == "quay.io/keycloak/keycloak" { print $$2 ":" $$3 }' deps.txt); \
	case "$$image" in \
		quay.io/keycloak/keycloak:*@sha256:????????????????????????????????????????????????????????????????) ;; \
		*) printf 'error: deps.txt has no digest-pinned quay.io/keycloak/keycloak entry\n' >&2; exit 1 ;; \
	esac; \
	for live_test in $(IDENTITY_LIVE_TESTS); do \
		if ! cargo test --manifest-path controller/Cargo.toml --locked -p workspace-controller --test identity_tests -- --ignored --exact --list "$$live_test" | grep -qx "$$live_test: test"; then \
			printf 'error: live test %s not found\n' "$$live_test" >&2; \
			exit 1; \
		fi; \
	done; \
	name="ws-identity-kc-$$$$"; \
	trap 'docker rm -f "$$name" >/dev/null 2>&1 || true' EXIT; \
	trap 'docker rm -f "$$name" >/dev/null 2>&1 || true; exit 130' INT; \
	trap 'docker rm -f "$$name" >/dev/null 2>&1 || true; exit 143' TERM; \
	KC_BOOTSTRAP_ADMIN_USERNAME=live-admin; \
	KC_BOOTSTRAP_ADMIN_PASSWORD=$$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))'); \
	export KC_BOOTSTRAP_ADMIN_USERNAME KC_BOOTSTRAP_ADMIN_PASSWORD; \
	docker run -d --name "$$name" -p 127.0.0.1::8080 \
		-e KC_BOOTSTRAP_ADMIN_USERNAME -e KC_BOOTSTRAP_ADMIN_PASSWORD "$$image" \
		start-dev --spi-x509cert-lookup-provider=haproxy --spi-x509cert-lookup-haproxy-ssl-client-cert=x-ssl-client-cert >/dev/null; \
	url="http://$$(docker port "$$name" 8080/tcp | head -n 1)"; \
	tries=0; \
	until python3 -c 'import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=2)' "$$url/realms/master" 2>/dev/null; do \
		tries=$$((tries + 1)); \
		if [ "$$tries" -ge 60 ]; then \
			printf 'error: Keycloak in %s not ready after 120 s\n' "$$name" >&2; \
			docker logs --tail 40 "$$name" >&2 || true; \
			exit 1; \
		fi; \
		sleep 2; \
	done; \
	printf 'Keycloak %s ready at %s\n' "$$image" "$$url"; \
	for live_test in $(IDENTITY_LIVE_TESTS); do \
		WS_IDENTITY_KEYCLOAK_URL="$$url" \
		WS_IDENTITY_KEYCLOAK_ADMIN_USER="$$KC_BOOTSTRAP_ADMIN_USERNAME" \
		WS_IDENTITY_KEYCLOAK_ADMIN_PASSWORD="$$KC_BOOTSTRAP_ADMIN_PASSWORD" \
		cargo test --manifest-path controller/Cargo.toml --locked -p workspace-controller --test identity_tests -- --ignored --nocapture --exact "$$live_test"; \
	done

# Live Git OIDC Bearer JWT proof (Issues #92, #162, U24): runs digest-pinned Keycloak + Forgejo
# over strict HTTPS with native AuthorizedIntegrations and exercises BOTH workspace-controller's
# real RFC 7523 token exchange + ForgejoGitAdapter AND the handed-over nexus_v2 kernel-node K6
# code fact reader (zero static PATs, zero client secrets, outside offline pre-ci).
verify-git-jwt-live:
	bash harness/verify-git-jwt-live.sh

# Dual-plane live end-to-end verification suite (Standalone + Kernel-Integrated 9 phases) on
# k3s + vCluster against freshly built workspace-controller and pinned nexus_v2 binaries (outside pre-ci).
# Exported as shell environment variables (never textually interpolated by Make) so untrusted
# workflow inputs cannot inject shell syntax or split arguments.
E2E_MODE ?= dual
E2E_NAMESPACE ?=
E2E_REPORT_OUT ?=
E2E_DRY_RUN ?=
E2E_REQUIRE_PREFIX ?=
# The full suite needs a container runtime for Phase F; set 0 for a visible skip instead.
E2E_REQUIRE_CONTAINER_RUNTIME ?= 1
export E2E_MODE
export E2E_NAMESPACE
export E2E_REPORT_OUT
export E2E_DRY_RUN
export E2E_REQUIRE_PREFIX
export E2E_REQUIRE_CONTAINER_RUNTIME
e2e-sandbox:
	@set -eu; \
	ns="$${E2E_NAMESPACE:-}"; \
	if [ -z "$$ns" ]; then \
		ns=$$(kubectl config view --minify --output 'jsonpath={..namespace}' 2>/dev/null || true); \
	fi; \
	if [ -z "$$ns" ]; then \
		printf 'error: set E2E_NAMESPACE=<sandbox-namespace> (or select a namespaced kube context)\n' >&2; \
		exit 1; \
	fi; \
	ctrl_bin="$${E2E_CONTROLLER_BIN:-}"; \
	if [ "$${E2E_DRY_RUN:-}" != "1" ] && [ "$${E2E_DRY_RUN:-}" != "true" ]; then \
		cargo build --manifest-path controller/Cargo.toml --bin workspace-controller --locked; \
		if [ -z "$$ctrl_bin" ]; then \
			ctrl_bin="$$(pwd)/controller/target/debug/workspace-controller"; \
		fi; \
	fi; \
	set -- --mode "$${E2E_MODE:-dual}" --namespace "$$ns"; \
	if [ -n "$${KERNEL_HANDOVER_DIR:-}" ]; then \
		set -- "$$@" --kernel-handover-dir "$$KERNEL_HANDOVER_DIR"; \
	fi; \
	if [ -n "$${NEXUS_LIVE_KERNEL_NODE_BIN:-}" ]; then \
		set -- "$$@" --kernel-node-bin "$$NEXUS_LIVE_KERNEL_NODE_BIN"; \
	fi; \
	if [ -n "$${NEXUS_LIVE_KERNEL_WORKER_BIN:-}" ]; then \
		set -- "$$@" --kernel-worker-bin "$$NEXUS_LIVE_KERNEL_WORKER_BIN"; \
	fi; \
	if [ -n "$${NEXUS_LIVE_KEY_STAND_IN_BIN:-}" ]; then \
		set -- "$$@" --key-stand-in-bin "$$NEXUS_LIVE_KEY_STAND_IN_BIN"; \
	fi; \
	if [ -n "$${NEXUS_V2_OPENAPI_JSON:-}" ]; then \
		set -- "$$@" --openapi-json "$$NEXUS_V2_OPENAPI_JSON"; \
	fi; \
	if [ -n "$$ctrl_bin" ]; then \
		set -- "$$@" --controller-bin "$$ctrl_bin"; \
	fi; \
	if [ -n "$${E2E_REPORT_OUT:-}" ]; then \
		set -- "$$@" --report-out "$$E2E_REPORT_OUT"; \
	fi; \
	if [ "$${E2E_REQUIRE_PREFIX:-}" = "1" ] || [ "$${E2E_REQUIRE_PREFIX:-}" = "true" ]; then \
		set -- "$$@" --require-e2e-namespace-prefix; \
	fi; \
	if [ "$${E2E_REQUIRE_CONTAINER_RUNTIME:-}" = "1" ] || [ "$${E2E_REQUIRE_CONTAINER_RUNTIME:-}" = "true" ]; then \
		set -- "$$@" --require-container-runtime; \
	fi; \
	if [ "$${E2E_DRY_RUN:-}" = "1" ] || [ "$${E2E_DRY_RUN:-}" = "true" ]; then \
		set -- "$$@" --dry-run; \
	fi; \
	$(RESOLVE_PYTHON_DEPS); \
	if [ -n "$$py_extra" ]; then \
		export PYTHONPATH="$$py_extra$${PYTHONPATH:+:$$PYTHONPATH}"; \
	fi; \
	python3 -m harness.probes.e2e_kernel "$$@"

# Fetches the RustSec advisory database unless CARGO_DENY_FLAGS=--offline is set with a cached DB.
deny:
	test "$$(cargo deny --version)" = "cargo-deny $(DENY_VERSION)"
	cargo deny $(CARGO_DENY_FLAGS) --locked --config deny.toml --manifest-path controller/Cargo.toml check

# Installs the pinned cargo-deny release binary verified by SHA-256 digest (Linux x86_64/aarch64).
deny-install:
	@set -eu; \
	os=$$(uname -s); \
	if [ "$$os" != "Linux" ]; then \
		printf 'error: deny-install supports Linux only (found %s); install cargo-deny %s manually\n' "$$os" "$(DENY_VERSION)" >&2; \
		exit 1; \
	fi; \
	arch=$$(uname -m); \
	case "$$arch" in \
		x86_64) target="x86_64-unknown-linux-musl"; sha="$(DENY_SHA256_X86_64)" ;; \
		aarch64) target="aarch64-unknown-linux-musl"; sha="$(DENY_SHA256_AARCH64)" ;; \
		*) printf 'error: unsupported architecture %s; install cargo-deny %s manually\n' "$$arch" "$(DENY_VERSION)" >&2; exit 1 ;; \
	esac; \
	archive="cargo-deny-$(DENY_VERSION)-$$target.tar.gz"; \
	url="https://github.com/EmbarkStudios/cargo-deny/releases/download/$(DENY_VERSION)/$$archive"; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	curl -fsSL "$$url" -o "$$tmp/$$archive"; \
	printf '%s  %s\n' "$$sha" "$$tmp/$$archive" | sha256sum -c -; \
	tar -xzf "$$tmp/$$archive" -C "$$tmp"; \
	mkdir -p "$(DENY_INSTALL_DIR)"; \
	install -m 0755 "$$tmp/cargo-deny-$(DENY_VERSION)-$$target/cargo-deny" "$(DENY_INSTALL_DIR)/cargo-deny"

# Installs the pinned Helm release binary verified by SHA-256 digest (Linux x86_64/aarch64).
helm-install:
	@set -eu; \
	os=$$(uname -s); \
	if [ "$$os" != "Linux" ]; then \
		printf 'error: helm-install supports Linux only (found %s); install helm %s manually\n' "$$os" "$(HELM_VERSION)" >&2; \
		exit 1; \
	fi; \
	arch=$$(uname -m); \
	case "$$arch" in \
		x86_64) target="linux-amd64"; sha="$(HELM_SHA256_X86_64)" ;; \
		aarch64) target="linux-arm64"; sha="$(HELM_SHA256_AARCH64)" ;; \
		*) printf 'error: unsupported architecture %s; install helm %s manually\n' "$$arch" "$(HELM_VERSION)" >&2; exit 1 ;; \
	esac; \
	archive="helm-v$(HELM_VERSION)-$$target.tar.gz"; \
	url="https://get.helm.sh/$$archive"; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	curl -fsSL "$$url" -o "$$tmp/$$archive"; \
	printf '%s  %s\n' "$$sha" "$$tmp/$$archive" | sha256sum -c -; \
	tar -xzf "$$tmp/$$archive" -C "$$tmp"; \
	mkdir -p "$(HELM_INSTALL_DIR)"; \
	install -m 0755 "$$tmp/$$target/helm" "$(HELM_INSTALL_DIR)/helm"

# Installs the pinned Kani verifier bundle verified by SHA-256 digest (Linux x86_64/aarch64).
# Requires the matching `cargo-kani` CLI plugin at exact KANI_VERSION (never runs unverified `cargo install`
# and never invokes `cargo kani --version` before a verified local bundle is present).
kani-install:
	@set -eu; \
	os=$$(uname -s); \
	if [ "$$os" != "Linux" ]; then \
		printf 'error: kani-install supports Linux only (found %s); install Kani %s manually\n' "$$os" "$(KANI_VERSION)" >&2; \
		exit 1; \
	fi; \
	command -v cargo-kani >/dev/null 2>&1 || { printf 'error: pre-provisioned cargo-kani %s is required (missing)\n' "$(KANI_VERSION)" >&2; exit 1; }; \
	kani_home="$${KANI_HOME:-$$HOME/.kani}"; \
	kani_dir="$$kani_home/kani-$(KANI_VERSION)"; \
	has_incomplete=0; \
	if [ -d "$$kani_home" ] && find "$$kani_home" -maxdepth 2 -name '*.tar.gz' 2>/dev/null | grep -q .; then \
		has_incomplete=1; \
	fi; \
	if [ -x "$$kani_dir/bin/kani-driver" ] && [ -x "$$kani_dir/bin/cbmc" ] && [ "$$has_incomplete" -eq 0 ]; then \
		kani_ver="$$(cargo kani --version 2>/dev/null || true)"; \
		case "$$kani_ver" in \
			"Kani Rust Verifier $(KANI_VERSION) (cargo plugin)"*) exit 0 ;; \
			*) printf 'error: pre-provisioned cargo-kani %s is required (got: %s)\n' "$(KANI_VERSION)" "$${kani_ver:-missing}" >&2; exit 1 ;; \
		esac; \
	fi; \
	arch=$$(uname -m); \
	case "$$arch" in \
		x86_64) target="x86_64-unknown-linux-gnu"; sha="$(KANI_SHA256_X86_64)" ;; \
		aarch64) target="aarch64-unknown-linux-gnu"; sha="$(KANI_SHA256_AARCH64)" ;; \
		*) printf 'error: unsupported architecture %s; install Kani %s manually\n' "$$arch" "$(KANI_VERSION)" >&2; exit 1 ;; \
	esac; \
	archive="kani-$(KANI_VERSION)-$$target.tar.gz"; \
	url="https://github.com/model-checking/kani/releases/download/kani-$(KANI_VERSION)/$$archive"; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	curl -fsSL "$$url" -o "$$tmp/$$archive"; \
	printf '%s  %s\n' "$$sha" "$$tmp/$$archive" | sha256sum -c -; \
	cargo kani setup --use-local-bundle "$$tmp/$$archive"; \
	if [ ! -x "$$kani_dir/bin/kani-driver" ] || [ ! -x "$$kani_dir/bin/cbmc" ]; then \
		printf 'error: Kani %s bundle missing under %s after setup\n' "$(KANI_VERSION)" "$$kani_dir" >&2; \
		exit 1; \
	fi; \
	kani_ver="$$(cargo kani --version 2>/dev/null || true)"; \
	case "$$kani_ver" in \
		"Kani Rust Verifier $(KANI_VERSION) (cargo plugin)"*) ;; \
		*) printf 'error: pre-provisioned cargo-kani %s is required (got: %s)\n' "$(KANI_VERSION)" "$${kani_ver:-missing}" >&2; exit 1 ;; \
	esac

# Discovers and runs every bounded `#[kani::proof]` harness across all crate source files under an explicit timeout guard.
kani-proofs:
	@set -eu; \
	command -v cargo-kani >/dev/null 2>&1 || { printf 'error: cargo-kani is not installed; provision Kani %s first\n' "$(KANI_VERSION)" >&2; exit 1; }; \
	command -v timeout >/dev/null 2>&1 || { printf 'error: timeout is not installed\n' >&2; exit 1; }; \
	kani_home="$${KANI_HOME:-$$HOME/.kani}"; \
	kani_dir="$$kani_home/kani-$(KANI_VERSION)"; \
	if [ ! -x "$$kani_dir/bin/kani-driver" ] || [ ! -x "$$kani_dir/bin/cbmc" ]; then \
		printf 'error: Kani %s bundle is missing under %s; run make kani-install\n' "$(KANI_VERSION)" "$$kani_dir" >&2; \
		exit 1; \
	fi; \
	if [ -d "$$kani_home" ] && find "$$kani_home" -maxdepth 2 -name '*.tar.gz' 2>/dev/null | grep -q .; then \
		printf 'error: incomplete Kani bundle archive present under %s; clean and run make kani-install\n' "$$kani_home" >&2; \
		exit 1; \
	fi; \
	kani_ver="$$(cargo kani --version)"; \
	case "$$kani_ver" in \
		"Kani Rust Verifier $(KANI_VERSION) (cargo plugin)"*) ;; \
		*) printf 'error: expected Kani Rust Verifier %s, got %s\n' "$(KANI_VERSION)" "$$kani_ver" >&2; exit 1 ;; \
	esac; \
	printf '%s\n' "$$kani_ver"; \
	for pkg in workspace-model workspace-controller; do \
		harnesses=$$(python3 -c 'import pathlib, re, sys; root = pathlib.Path(sys.argv[1]); pat = re.compile(r"#\[kani::proof\](?:\s*(?:#\[[^\]]*\]|//[^\n]*|/\*[\s\S]*?\*/))*\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z0-9_]+)"); names = [m for p in sorted(root.rglob("*.rs")) for m in pat.findall(p.read_text(encoding="utf-8"))]; assert names, f"no #[kani::proof] harnesses found under {root}"; print("\n".join(names))' "controller/crates/$$pkg/src"); \
		printf '%s\n' "$$harnesses" | while IFS= read -r harness; do \
			[ -n "$$harness" ] || continue; \
			printf '==> Kani [%s] %s (timeout=%ss)\n' "$$pkg" "$$harness" "$(KANI_TIMEOUT)"; \
			timeout "$(KANI_TIMEOUT)" cargo kani --manifest-path controller/Cargo.toml -p "$$pkg" --harness "$$harness"; \
		done; \
	done

# Feature: WS6. Host proof of the identity adapter (issue #17, U5) against the cluster-admin host in
# KUBECONFIG, described by IDENTITY_HOST_FILE: its own realm in the base's Keycloak, two vCluster
# Streams and the controller, torn down at the end (outside pre-ci; harness/probes/identity_host/).
# IDENTITY_HOST_FAULT (`reuse-off` or `two-step-rotation`) plants a fault the run must catch.
IDENTITY_HOST_FILE ?= harness/probes/identity_host/host.example.yaml
IDENTITY_HOST_EVIDENCE ?=
IDENTITY_HOST_FAULT ?=
probe-identity-host:
	@set -eu; \
	$(RESOLVE_PYTHON_DEPS); \
	if [ -n "$$py_extra" ]; then \
		export PYTHONPATH="$$py_extra$${PYTHONPATH:+:$$PYTHONPATH}"; \
	fi; \
	python3 -m harness.probes.identity_host.probe run --host-file "$(IDENTITY_HOST_FILE)" $(if $(IDENTITY_HOST_EVIDENCE),--evidence "$(IDENTITY_HOST_EVIDENCE)") $(if $(IDENTITY_HOST_FAULT),--plant-fault "$(IDENTITY_HOST_FAULT)")

# Feature: WS-UX-3c (#174). Real-cluster 6-check multi-user acceptance probe for interactive per-Stream
# terminal workbenches behind apps-login (Keycloak OIDC) + terminal-broker + per-user Kata pods
# (strictly outside offline pre-ci; run only against an owner-approved cluster).
TERMINAL_PROBE_CONFIG ?= harness/probes/terminal/probe.example.yaml
TERMINAL_PROBE_EVIDENCE ?=
probe-terminal:
	@set -eu; \
	$(RESOLVE_PYTHON_DEPS); \
	if [ -n "$$py_extra" ]; then \
		export PYTHONPATH="$$py_extra$${PYTHONPATH:+:$$PYTHONPATH}"; \
	fi; \
	python3 -m harness.probes.terminal run --config "$(TERMINAL_PROBE_CONFIG)" $(if $(TERMINAL_PROBE_EVIDENCE),--evidence "$(TERMINAL_PROBE_EVIDENCE)")

# Feature: WS-UX-4e (#186). Real-cluster 6-check multi-user Hybrid Desktop E2E acceptance probe covering
# upfront Connect Portal login, Silent SSO into /desktop/, COOP/COEP + Desktop CSP, locked Wisp mux +
# nexus-exec + 9p2000.L /work + 13m pre-expiry HANDOVER, multi-user isolation, and downstream identity /
# zero-key Responses API verification (strictly outside offline pre-ci; owner-approved clusters only).
DESKTOP_PROBE_CONFIG ?= harness/probes/terminal/probe.desktop.example.yaml
DESKTOP_PROBE_EVIDENCE ?=
probe-desktop:
	@set -eu; \
	$(RESOLVE_PYTHON_DEPS); \
	if [ -n "$$py_extra" ]; then \
		export PYTHONPATH="$$py_extra$${PYTHONPATH:+:$$PYTHONPATH}"; \
	fi; \
	python3 -m harness.probes.terminal run --desktop --config "$(DESKTOP_PROBE_CONFIG)" $(if $(DESKTOP_PROBE_EVIDENCE),--evidence "$(DESKTOP_PROBE_EVIDENCE)")

# Feature: WS-INST-1. Installs the pinned docker-buildx CLI plugin verified by SHA-256 digest.
controller-image-install:
	sh controller/scripts/buildx-install.sh

# Feature: WS-INST-1. Builds the reproducible non-root distroless `workspace-controller` OCI archive
# twice with Docker BuildKit (`SOURCE_DATE_EPOCH`, `rewrite-timestamp=true`, `--no-cache`) from
# `git archive HEAD controller` and compares index, manifest, config, and layer digests fail-closed.
# Set `CONTROLLER_IMAGE_PLANT_NONDETERMINISTIC=1` to plant a non-deterministic layer and prove refusal.
controller-image:
	sh controller/scripts/build-reproducible-image.sh

# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173). Builds the multi-arch
# (linux/amd64, linux/arm64) non-root Terminal Workbench OCI image from `tools/terminal-workbench/Containerfile`.
terminal-workbench-image:
	sh tools/terminal-workbench/build-image.sh

# Feature: WS-UX-4e (#186). Builds the multi-arch (linux/amd64, linux/arm64) non-root Hybrid Desktop
# Workbench OCI image from `tools/terminal-workbench/Containerfile.desktop` with SHA-256 static bundle verification.
desktop-workbench-image:
	sh tools/terminal-workbench/build-image.sh --desktop

# Feature: WS-UX-3. Builds the multi-arch (linux/amd64, linux/arm64) non-root Coding-Harness
# Hybrid Desktop OCI image (`pi` + pinned static musl `codex` from `tools/terminal-workbench/codex-agent.env`)
# from `tools/terminal-workbench/Containerfile.harness` with SHA-256 verification.
harness-workbench-image:
	sh tools/terminal-workbench/build-image.sh --harness

# Feature: WS-UX-3. Explicitly builds the multi-arch Coding-Harness OCI image with the pinned
# `openai/codex` binary (`tools/terminal-workbench/codex-agent.env`) alongside `pi`.
harness-codex-image:
	sh tools/terminal-workbench/build-image.sh --harness --with-codex

# Feature: WS-INST-3. Declarative single-node throwaway-host base composition bring-up and teardown
# (strictly outside offline `make pre-ci`; targets the cluster configured by KUBECONFIG).
THROWAWAY_RELEASE_NAME ?= throwaway-base
THROWAWAY_VALUES_FILE ?=
THROWAWAY_WAIT_TIMEOUT ?= 300s
THROWAWAY_DELETE_CRDS ?= 0
THROWAWAY_CILIUM_CHART_TGZ ?=
THROWAWAY_DELETE_CILIUM ?= 0
export THROWAWAY_RELEASE_NAME
export THROWAWAY_VALUES_FILE
export THROWAWAY_WAIT_TIMEOUT
export THROWAWAY_DELETE_CRDS
export THROWAWAY_CILIUM_CHART_TGZ
export THROWAWAY_DELETE_CILIUM
throwaway-base-up:
	bash deploy/throwaway-host/scripts/up.sh

throwaway-base-down:
	bash deploy/throwaway-host/scripts/down.sh

# Feature: WS-INST-4, WS-ENT-2. Declarative throwaway-host core (W2 two-layer Argo CD
# Application/kernel + key-stand-in) and workspace-controller (charts/installation) bring-up and
# teardown (strictly outside offline pre-ci).
THROWAWAY_CORE_RELEASE ?= nexus-core
THROWAWAY_CORE_NS ?= ws-core
THROWAWAY_CTRL_NS ?= ws-ctrl
THROWAWAY_FACTORY ?= throwaway
THROWAWAY_INSTALLATION_NAME ?= throwaway-host
THROWAWAY_TRUST_DOMAIN ?=
THROWAWAY_KERNEL_PATH ?=
THROWAWAY_LABEL_PREFIX ?=
THROWAWAY_ENTRY_DOMAIN ?=
THROWAWAY_REALM ?=
THROWAWAY_DECLARATION_REPO ?=
THROWAWAY_DECLARATION_REVISION ?= main
THROWAWAY_DATA_CLASSES ?=
THROWAWAY_STORAGE_CLASS ?=
THROWAWAY_SNAPSHOT_CLASS ?=
THROWAWAY_OPERATOR_SUBJECT ?= operator
THROWAWAY_OPERATOR_CAPABILITIES ?=
THROWAWAY_OPERATOR_TASKS ?=
THROWAWAY_ADAPTERS ?=
THROWAWAY_ADAPTER_SPIFFE_HELPER_IMAGE ?=
THROWAWAY_GATE_RULES_FILE ?=
THROWAWAY_GATE_CLASSES_JSON ?=
THROWAWAY_EXTRA_KEYS_FILE ?=
THROWAWAY_MODULES_DIR ?=
THROWAWAY_ENABLE_VIEWS_KEY ?= 0
THROWAWAY_KERNEL_SERVICE_ACCOUNT ?=
THROWAWAY_KERNEL_OIDC_CLIENT_ID ?=
THROWAWAY_KERNEL_OIDC_SCOPE ?=
THROWAWAY_CONTROLLER_GIT_TOKEN_FILE ?=
THROWAWAY_CONTROLLER_OIDC_SCOPE ?=
THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE ?=
THROWAWAY_CONFIGURE_FORGEJO_HOOKS ?=
THROWAWAY_GIT_STATUS_CONTEXT ?=
THROWAWAY_EXTRA_STATUS_CONTEXTS ?=
THROWAWAY_ARGOCD_GIT_TOKEN_FILE ?=
THROWAWAY_ARGOCD_GIT_USERNAME ?=
THROWAWAY_VALUES_OBJECT_OUT ?=
THROWAWAY_WITH_SNAPSHOTS ?=
THROWAWAY_WITH_GATEWAY ?=
THROWAWAY_TEARDOWN_BASE ?=
KERNEL_CHART_DIR ?=
KERNEL_CHART_DIGEST ?=
BOUNDARY_CHART_DIGEST ?=
VCLUSTER_CHART_DIGEST ?=
VCLUSTER_CHART_TGZ ?=
VCLUSTER_RING1_CHART_DIGEST ?=
VCLUSTER_RING1_CHART_TGZ ?=
ADAPTER_CHART_DIGEST ?=
CONTROLLER_IMAGE_DIGEST ?=
KEY_STAND_IN_DIGEST ?=
export THROWAWAY_CORE_RELEASE
export THROWAWAY_CORE_NS
export THROWAWAY_CTRL_NS
export THROWAWAY_FACTORY
export THROWAWAY_INSTALLATION_NAME
export THROWAWAY_TRUST_DOMAIN
export THROWAWAY_KERNEL_PATH
export THROWAWAY_LABEL_PREFIX
export THROWAWAY_ENTRY_DOMAIN
export THROWAWAY_REALM
export THROWAWAY_DECLARATION_REPO
export THROWAWAY_DECLARATION_REVISION
export THROWAWAY_DATA_CLASSES
export THROWAWAY_STORAGE_CLASS
export THROWAWAY_SNAPSHOT_CLASS
export THROWAWAY_OPERATOR_SUBJECT
export THROWAWAY_OPERATOR_CAPABILITIES
export THROWAWAY_OPERATOR_TASKS
export THROWAWAY_ADAPTERS
export THROWAWAY_ADAPTER_SPIFFE_HELPER_IMAGE
export THROWAWAY_GATE_RULES_FILE
export THROWAWAY_GATE_CLASSES_JSON
export THROWAWAY_EXTRA_KEYS_FILE
export THROWAWAY_MODULES_DIR
export THROWAWAY_ENABLE_VIEWS_KEY
export THROWAWAY_KERNEL_SERVICE_ACCOUNT
export THROWAWAY_KERNEL_OIDC_CLIENT_ID
export THROWAWAY_KERNEL_OIDC_SCOPE
export THROWAWAY_CONTROLLER_GIT_TOKEN_FILE
export THROWAWAY_CONTROLLER_OIDC_SCOPE
export THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE
export THROWAWAY_CONFIGURE_FORGEJO_HOOKS
export THROWAWAY_GIT_STATUS_CONTEXT
export THROWAWAY_EXTRA_STATUS_CONTEXTS
export THROWAWAY_ARGOCD_GIT_TOKEN_FILE
export THROWAWAY_ARGOCD_GIT_USERNAME
export THROWAWAY_VALUES_OBJECT_OUT
export THROWAWAY_WITH_SNAPSHOTS
export THROWAWAY_WITH_GATEWAY
export THROWAWAY_TEARDOWN_BASE
export KERNEL_CHART_DIR
export KERNEL_CHART_DIGEST
export BOUNDARY_CHART_DIGEST
export VCLUSTER_CHART_DIGEST
export VCLUSTER_CHART_TGZ
export VCLUSTER_RING1_CHART_DIGEST
export VCLUSTER_RING1_CHART_TGZ
export ADAPTER_CHART_DIGEST
export CONTROLLER_IMAGE_DIGEST
export KEY_STAND_IN_DIGEST
throwaway-core-up:
	bash deploy/throwaway-host/scripts/core-up.sh

throwaway-core-down:
	bash deploy/throwaway-host/scripts/core-down.sh

# Feature: WS-INST-4, WS9, WS2c, WS-ENT-2. One-command reproducible acceptance bring-up and reverse
# teardown on the throwaway host (base + CSI snapshots + gateway + W2 Argo CD Application/kernel +
# workspace-controller; strictly outside offline pre-ci).
throwaway-acceptance-up:
	bash deploy/throwaway-host/scripts/acceptance-up.sh

throwaway-acceptance-down:
	bash deploy/throwaway-host/scripts/acceptance-down.sh

# Feature: WS9. Snapshot-capable CSI add-on for the throwaway host (after throwaway-base-up; single node only).
throwaway-snapshots-up:
	bash deploy/throwaway-snapshots/scripts/up.sh

throwaway-snapshots-down:
	bash deploy/throwaway-snapshots/scripts/down.sh

# Feature: WS2c. Core Gateway add-on (agentgateway v1.7.0 + envoyproxy/ratelimit + Valkey + mock LLM echo)
# for the single-node throwaway host (strictly outside offline pre-ci).
throwaway-gateway-up:
	bash deploy/throwaway-gateway/scripts/up.sh

throwaway-gateway-down:
	bash deploy/throwaway-gateway/scripts/down.sh
