#!/bin/sh
# Feature: WS-UX-3 — Hybrid Desktop Coding-Harness Runtime (WS-UX-5, #193)
#
# POSIX wrapper around the pinned static musl `codex` binary (`/opt/nexus-extra-bin/codex`):
#   1. Ensures a writable `CODEX_HOME` directory exists and seeds minimal air-gapped
#      `config.toml` defaults (`check_for_update_on_startup = false`,
#      `[features] daemon_auto_start = false, plugins = false`) if absent without
#      clobbering gateway-provisioned or user-customized configs.
#   2. Automatically injects `--no-daemon` for interactive TUI invocations (bare `codex`,
#      `codex [PROMPT]`, `resume`, `fork`, `agents`) because standalone musl `0.172.0`
#      binaries refuse background daemon auto-start without a full local package.
#   3. Preserves `--version`, `--help`, `doctor`, `exec`, `review`, `features`, `completion`,
#      and all non-TUI subcommands unchanged, and never duplicates `--no-daemon` or
#      conflicts with `--remote`.
set -eu

REAL_BIN="${NEXUS_CODEX_REAL_BIN:-/opt/nexus-extra-bin/codex}"
if [ ! -x "$REAL_BIN" ]; then
	printf 'codex: missing real binary %s\n' "$REAL_BIN" >&2
	exit 127
fi

if [ -n "${CODEX_HOME:-}" ]; then
	_codex_home="$CODEX_HOME"
elif [ -n "${HOME:-}" ]; then
	_codex_home="${HOME%/}/.codex"
else
	_codex_home="/home/nonroot/.codex"
fi

if [ ! -e "$_codex_home" ] && [ ! -L "$_codex_home" ]; then
	(umask 077 && mkdir -p "$_codex_home") 2>/dev/null || true
fi
if [ ! -d "$_codex_home" ] && [ ! -L "$_codex_home" ]; then
	_fallback_home="${TMPDIR:-/tmp}/codex-home-$(id -u)"
	if [ ! -L "$_fallback_home" ] && (umask 077 && mkdir -p "$_fallback_home") 2>/dev/null; then
		_codex_home="$_fallback_home"
		CODEX_HOME="$_codex_home"
		export CODEX_HOME
	fi
fi

if [ -d "$_codex_home" ] && [ ! -L "$_codex_home" ] && [ -w "$_codex_home" ] \
	&& [ ! -e "$_codex_home/config.toml" ] && [ ! -L "$_codex_home/config.toml" ]; then
	(
		umask 077
		cat <<'EOF' > "$_codex_home/config.toml"
# Default air-gapped config seeded by nexus terminal-workbench
check_for_update_on_startup = false

[features]
daemon_auto_start = false
plugins = false
EOF
	) 2>/dev/null || true
fi

_has_no_daemon=0
_has_remote=0
_has_help_or_ver=0
_subcmd=""
_skip_next=0
_end_opts=0

for _arg in "$@"; do
	if [ "$_end_opts" -eq 1 ]; then
		break
	fi
	if [ "$_skip_next" -eq 1 ]; then
		_skip_next=0
		continue
	fi
	case "$_arg" in
		--)
			_end_opts=1
			;;
		--no-daemon)
			_has_no_daemon=1
			;;
		--remote)
			_has_remote=1
			_skip_next=1
			;;
		--remote=*)
			_has_remote=1
			;;
		-h|--help|-V|--version)
			_has_help_or_ver=1
			;;
		-c|--config|--enable|--disable|--remote-auth-token-env|-i|--image|-m|--model|--local-provider|-p|--profile|-s|--sandbox|-C|--cd|--add-dir|-a|--ask-for-approval)
			if [ -z "$_subcmd" ]; then
				_skip_next=1
			fi
			;;
		-*)
			;;
		*)
			if [ -z "$_subcmd" ]; then
				_subcmd="$_arg"
			fi
			;;
	esac
done

if [ "$_has_no_daemon" -eq 1 ] || [ "$_has_remote" -eq 1 ] || [ "$_has_help_or_ver" -eq 1 ]; then
	exec "$REAL_BIN" "$@"
fi

case "$_subcmd" in
	exec|e|review|login|logout|mcp|plugin|app-server|remote-control|completion|update|doctor|sandbox|debug|apply|a|queue|archive|delete|migrate-rollouts|migrate-nfs-db|unarchive|cloud|exec-server|features|help)
		exec "$REAL_BIN" "$@"
		;;
	*)
		exec "$REAL_BIN" --no-daemon "$@"
		;;
esac
