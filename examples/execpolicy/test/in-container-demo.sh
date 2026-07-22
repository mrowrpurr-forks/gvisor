#!/bin/bash
# Locates the bazel-built runsc and execpolicy binaries inside the build-env
# container and runs the end-to-end demo. Intended to be run in a privileged
# container so runsc can create a sandbox.
set -u
cd /gvisor || exit 1

RUNSC="$(find bazel-bin/runsc -name runsc -type f 2>/dev/null | head -1)"
EXECPOLICY="$(find bazel-bin/examples/execpolicy -name execpolicy -type f 2>/dev/null | head -1)"

[ -x "$RUNSC" ] || { echo "runsc binary not found (build //runsc:runsc first)"; exit 1; }
[ -x "$EXECPOLICY" ] || { echo "execpolicy binary not found"; exit 1; }

echo "runsc:      $RUNSC"
echo "execpolicy: $EXECPOLICY"
"$RUNSC" --version || true

export RUNSC EXECPOLICY
export CONFIG=/gvisor/examples/execpolicy/pod_init.json
export SOCK=/tmp/execpolicy.sock

exec bash /gvisor/examples/execpolicy/test/run-demo.sh
