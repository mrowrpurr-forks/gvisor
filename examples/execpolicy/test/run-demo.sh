#!/bin/bash
# Copyright 2024 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# End-to-end demonstration of synchronous exec approval.
#
# Expects RUNSC, EXECPOLICY, CONFIG (see in-container-demo.sh). It starts the
# policy daemon, then uses `runsc do` to exercise:
#
#   1. container-start gate: the initial process `sh -c '...MARKER...'` is denied
#      before it runs (neither BEFORE nor AFTER prints).
#   2. execve gate: an allowed initial shell performs a guest execve of a
#      command whose argv is assembled at runtime to carry the marker; the
#      execve (sentry/execve) is denied, so the target never runs.
#   3. allow: a benign command runs normally.
set -u

RUNSC="${RUNSC:-runsc}"
EXECPOLICY="${EXECPOLICY:-execpolicy}"
CONFIG="${CONFIG:-/etc/execpolicy/pod_init.json}"
SOCK="${SOCK:-/tmp/execpolicy.sock}"

rc=0
fail() { echo "FAIL: $*" >&2; rc=1; }
info() { echo "=== $*"; }

rm -f "$SOCK"
"$EXECPOLICY" --endpoint "$SOCK" &
DAEMON_PID=$!
trap 'kill $DAEMON_PID 2>/dev/null' EXIT

for _ in $(seq 1 50); do
  [ -S "$SOCK" ] && break
  sleep 0.1
done
[ -S "$SOCK" ] || { echo "FAIL: daemon socket never appeared"; exit 1; }

RUNSC_ARGS=(--rootless --network=none --ignore-cgroups --pod-init-config="$CONFIG")
runsc_do() { "$RUNSC" "${RUNSC_ARGS[@]}" do "$@" 2>&1; }

# --- 1. container-start gate ---------------------------------------------------
info "container-start: sh -c 'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER'"
OUT="$(runsc_do sh -c 'echo BEFORE && echo AGENTEXEC_TEST_DENY && echo AFTER')"; RC=$?
echo "$OUT"; echo "(exit $RC)"
echo "$OUT" | grep -q BEFORE && fail "BEFORE printed; container-start not gated"
echo "$OUT" | grep -q AFTER  && fail "AFTER printed; container-start not gated"
[ "$RC" -ne 0 ] || fail "denied container-start returned success"
[ "$rc" -eq 0 ] && info "OK: initial process denied before running"

# --- 2. execve gate ------------------------------------------------------------
# The initial shell's argv does not literally contain the marker (assembled from
# parts), so container-start allows it; the exec of /bin/echo carries the marker
# in argv and must be denied by sentry/execve.
info "execve: allowed shell execs a marker-bearing command"
OUT="$(runsc_do sh -c 'p=AGENTEXEC; s=_TEST_DENY; exec /bin/echo EXECVE_RAN:$p$s')"; RC=$?
echo "$OUT"; echo "(exit $RC)"
echo "$OUT" | grep -q EXECVE_RAN && fail "EXECVE_RAN printed; execve not gated"
[ "$RC" -ne 0 ] || fail "denied execve returned success"
[ "$rc" -eq 0 ] && info "OK: guest execve denied"

# --- 3. allow ------------------------------------------------------------------
info "allow: sh -c 'echo ALLOWED'"
OUT="$(runsc_do sh -c 'echo ALLOWED')"; RC=$?
echo "$OUT"; echo "(exit $RC)"
echo "$OUT" | grep -q ALLOWED || fail "allowed command did not print ALLOWED"
[ "$rc" -eq 0 ] && info "OK: allowed command ran"

[ "$rc" -eq 0 ] && echo "DEMO PASSED" || echo "DEMO FAILED"
exit "$rc"
