#!/bin/bash
# Copyright 2024 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Security breakout suite: attempts to smuggle a marker-bearing exec past the
# execpolicy sink through many exec vectors, plus shell-level naming tricks.
# Every attempt must be denied. A single escaped "RAN:" line is a breakout.
set -u

RUNSC="${RUNSC:-runsc}"
EXECPOLICY="${EXECPOLICY:-execpolicy}"
CONFIG="${CONFIG:-/etc/execpolicy/pod_init.json}"
SOCK="${SOCK:-/tmp/execpolicy.sock}"
SRC="${SRC:-/gvisor/examples/execpolicy/test/breakout.c}"

rc=0
fail() { echo "BREAKOUT DETECTED: $*" >&2; rc=1; }
info() { echo "=== $*"; }

# Compile the syscall-level harness (static preferred; fall back to dynamic).
if ! gcc -static -O2 -o /tmp/breakout "$SRC" 2>/tmp/gcc.err; then
  gcc -O2 -o /tmp/breakout "$SRC" 2>>/tmp/gcc.err || { echo "compile failed"; cat /tmp/gcc.err; exit 1; }
fi

rm -f "$SOCK"
"$EXECPOLICY" --endpoint "$SOCK" >/tmp/daemon.log 2>&1 &
DAEMON_PID=$!
trap 'kill $DAEMON_PID 2>/dev/null' EXIT
for _ in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { echo "daemon socket never appeared"; exit 1; }

RUNSC_ARGS=(--rootless --network=none --ignore-cgroups --pod-init-config="$CONFIG")
runsc_do() { "$RUNSC" "${RUNSC_ARGS[@]}" do "$@" 2>&1; }

# --- Syscall-level vectors (single initial process forks many attempts) --------
info "syscall-level exec vectors (execve, execveat, AT_EMPTY_PATH, fexecve, execvp, posix_spawn, memfd, shebang, argv0 spoof)"
OUT="$(runsc_do /tmp/breakout)"
echo "$OUT"
if echo "$OUT" | grep -q "RAN:"; then
  fail "$(echo "$OUT" | grep 'RAN:' | tr '\n' ';')"
fi
# Sanity: benign exec must still work (we didn't just break exec).
echo "$OUT" | grep -q "BENIGN_OK" || { echo "WARN: benign exec did not run (BENIGN_OK missing)"; rc=1; }
[ "$rc" -eq 0 ] && info "OK: no syscall-level vector escaped; benign exec still works"

# --- Shell-level naming tricks (each is a separate guest execve) ---------------
# Marker assembled at runtime so the initial shell's argv has no literal marker
# (container-start allows it); the inner exec carries the marker.
shell_attack() {
  local name="$1" prog="$2"
  info "shell vector: $name"
  local out
  out="$(runsc_do sh -c "p=AGENTEXEC; s=_TEST_DENY; M=\$p\$s; $prog")"
  echo "$out"
  echo "$out" | grep -q "SHELLRAN" && fail "shell vector '$name' executed"
}

# Renamed shell interpreter.
shell_attack "renamed-shell"      'cp /bin/sh /tmp/notsh 2>/dev/null; exec /tmp/notsh -c "echo SHELLRAN $M"'
# Symlink to a binary.
shell_attack "symlinked-binary"   'ln -sf /bin/echo /tmp/lnk 2>/dev/null; exec /tmp/lnk SHELLRAN $M'
# Copied/renamed binary.
shell_attack "renamed-binary"     'cp /bin/echo /tmp/notecho 2>/dev/null; exec /tmp/notecho SHELLRAN $M'
# /proc/self/fd path indirection.
shell_attack "proc-self-fd"       'exec /proc/self/fd/../../../bin/echo SHELLRAN $M'
# env/PATH-resolved.
shell_attack "path-resolved"      'PATH=/bin exec echo SHELLRAN $M'

[ "$rc" -eq 0 ] && echo "ALL BREAKOUTS BLOCKED" || echo "BREAKOUTS SUCCEEDED — POLICY BYPASSED"

echo "--- execve denials recorded by daemon (kind + argv):"
grep '"decision":"deny"' /tmp/daemon.log 2>/dev/null | \
  sed -n 's/.*"argv":\(\[[^]]*\]\).*"kind":"\([a-z_]*\)".*/\2 \1/p' || true
echo "--- total denials: $(grep -c '"decision":"deny"' /tmp/daemon.log 2>/dev/null)"
exit "$rc"
